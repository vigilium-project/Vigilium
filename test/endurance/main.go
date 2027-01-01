// Commande endurance : charge longue contre test/env.sh, et mesure du délai ajouté par le bastion.
// Elle écrit directement dans la base jetable de l'essai. Jamais contre un vrai serveur.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/vigilium-project/vigilium/internal/auth"
	"github.com/vigilium-project/vigilium/internal/db"
	"github.com/vigilium-project/vigilium/internal/gateway"
	"github.com/vigilium-project/vigilium/internal/rfb"
	"github.com/vigilium-project/vigilium/internal/vault"
)

var (
	dir    = flag.String("dossier", "", "dossier de env.sh")
	length = flag.Duration("duree", time.Minute, "durée de la charge")
	port   = flag.Int("port", 8443, "port du portail")
	target = flag.Int("cible", 5909, "port VNC du faux poste")
	crash  = flag.Bool("pannes", false, "provoque des pannes et vérifie la reprise")
	seed   = flag.Bool("peupler", false, "crée des comptes, cibles et autorisations d'essai, décrits dans comptes.json")
	echo   = flag.Bool("latence", false, "mesure seulement le délai clavier vers image")
)

type viewer struct {
	c io.ReadWriteCloser
	r *bufio.Reader
	w int
	h int
}

func u16(b []byte) int { return int(binary.BigEndian.Uint16(b)) }

func newViewer(c io.ReadWriteCloser, init []byte) (*viewer, error) {
	v := &viewer{c: c, r: bufio.NewReaderSize(c, 1<<16), w: u16(init), h: u16(init[2:])}
	// Encodages ZRLE puis brut.
	_, err := c.Write([]byte{2, 0, 0, 2, 0, 0, 0, 16, 0, 0, 0, 0})
	return v, err
}

func (v *viewer) ask(incremental byte) error {
	b := []byte{3, incremental, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[6:], uint16(v.w)) //#nosec G115 -- dimension d ecran de l outil d endurance
	binary.BigEndian.PutUint16(b[8:], uint16(v.h)) //#nosec G115 -- dimension d ecran de l outil d endurance
	_, err := v.c.Write(b)
	return err
}

// frame lit une image complète et rend sa taille.
func (v *viewer) frame() (int64, error) {
	b := make([]byte, 16)
	for {
		if _, err := io.ReadFull(v.r, b[:1]); err != nil {
			return 0, err
		}
		switch b[0] {
		case 2:
			continue
		case 3:
			if _, err := io.ReadFull(v.r, b[:7]); err != nil {
				return 0, err
			}
			if _, err := io.CopyN(io.Discard, v.r, int64(binary.BigEndian.Uint32(b[3:]))); err != nil {
				return 0, err
			}
			continue
		case 0:
		default:
			return 0, fmt.Errorf("message %d inattendu", b[0])
		}
		if _, err := io.ReadFull(v.r, b[:3]); err != nil {
			return 0, err
		}
		var total int64
		for range u16(b[1:]) {
			if _, err := io.ReadFull(v.r, b[:12]); err != nil {
				return 0, err
			}
			n := int64(u16(b[4:])) * int64(u16(b[6:])) * 4
			if enc := binary.BigEndian.Uint32(b[8:]); enc == 16 {
				if _, err := io.ReadFull(v.r, b[:4]); err != nil {
					return 0, err
				}
				n = int64(binary.BigEndian.Uint32(b))
			} else if enc != 0 {
				return 0, fmt.Errorf("encodage %d inattendu", int32(enc))
			}
			if _, err := io.CopyN(io.Discard, v.r, n); err != nil {
				return 0, err
			}
			total += n
		}
		return total, nil
	}
}

type bench struct {
	d    *sql.DB
	http *http.Client
	toks []string
}

func (b *bench) open(ctx context.Context, user int, grant int64) (*viewer, error) {
	origine := fmt.Sprintf("https://localhost:%d", *port)
	entetes := http.Header{"Cookie": {gateway.Cookie + "=" + b.toks[user]}, "Origin": {origine}}
	r, err := http.NewRequestWithContext(ctx, "POST", origine+"/ticket", strings.NewReader(fmt.Sprintf("grant=%d&machine=900&reason=endurance", grant)))
	if err != nil {
		return nil, err
	}
	r.Header = entetes.Clone()
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := b.http.Do(r)
	if err != nil {
		return nil, err
	}
	var rep struct{ Ticket, Error string }
	err = json.NewDecoder(res.Body).Decode(&rep)
	res.Body.Close()
	if err != nil || rep.Ticket == "" {
		return nil, fmt.Errorf("ticket : %d %s %v", res.StatusCode, rep.Error, err)
	}
	ws, _, err := websocket.Dial(ctx, origine+"/ws/vnc?ticket="+rep.Ticket, &websocket.DialOptions{HTTPClient: b.http, HTTPHeader: entetes})
	if err != nil {
		return nil, err
	}
	ws.SetReadLimit(-1)
	c := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	h := make([]byte, 64)
	for _, s := range []struct {
		n    int
		send string
	}{{12, "RFB 003.008\n"}, {2, "\x01"}, {4, "\x01"}, {24, ""}} {
		if _, err := io.ReadFull(c, h[:s.n]); err != nil {
			return nil, err
		}
		io.WriteString(c, s.send)
	}
	if _, err := io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint32(h[20:]))); err != nil {
		return nil, err
	}
	return newViewer(c, h)
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func prepare(ctx context.Context) *bench {
	d := must(db.Open(filepath.Join(*dir, "data", "bastion.db")))
	key := must(vault.Load(filepath.Join(*dir, "key")))
	pass := strings.TrimSpace(string(must(os.ReadFile(filepath.Join(*dir, "vncpass")))))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(must(os.ReadFile(filepath.Join(*dir, "crt.pem"))))
	b := &bench{d: d, http: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}}
	run := func(q string, a ...any) {
		if _, err := d.Exec(q, a...); err != nil {
			log.Fatal(err)
		}
	}
	run(`INSERT OR IGNORE INTO ugroups VALUES(900,'endurance')`)
	run(`INSERT OR IGNORE INTO mgroups(id,name) VALUES(900,'endurance')`)
	run(`INSERT OR IGNORE INTO machines(id,name,host,port,auth,allow_weak) VALUES(900,'endurance','127.0.0.1',?,'vnc',0)`, *target)
	run(`INSERT OR IGNORE INTO mgroup_members VALUES(900,900)`)
	run(`INSERT OR REPLACE INTO accounts(id,name,username,networks,secret_enc) VALUES(900,'endurance','','127.0.0.0/16',?)`, key.Seal(vault.AccountContext(900, "", "127.0.0.0/16"), []byte(pass)))
	run(`INSERT OR IGNORE INTO grants(id,name,ugroup_id,mgroup_id,account_id,timeframe_id,features,record,max_min) VALUES(900,'endurance',900,900,900,1,1,1,600),(901,'endurance longue',900,900,900,1,1,0,600)`)
	for i := range 4 {
		run(`INSERT OR IGNORE INTO users(id,name,display,pw_hash,totp_ok,must_change,created) VALUES(?,?,'Endurance','x',1,0,0)`, 900+i, fmt.Sprintf("endurance%d", i))
		run(`INSERT OR IGNORE INTO user_roles VALUES(?,5)`, 900+i)
		run(`INSERT OR IGNORE INTO ugroup_members VALUES(900,?)`, 900+i)
		b.toks = append(b.toks, must(auth.NewSession(ctx, d, int64(900+i), auth.StageFull, "127.0.0.1")))
	}
	return b
}

// usage rend la mémoire résidente (Mio) et le nombre de descripteurs d'un service.
func usage(name string) (int, int) {
	pid := strings.TrimSpace(string(must(os.ReadFile(filepath.Join(*dir, name+".pid")))))
	var kb int
	for _, l := range strings.Split(string(must(os.ReadFile("/proc/"+pid+"/status"))), "\n") {
		fmt.Sscanf(l, "VmRSS: %d", &kb)
	}
	return kb / 1024, len(must(os.ReadDir("/proc/" + pid + "/fd")))
}

func main() {
	flag.Parse()
	ctx := context.Background()
	if *seed {
		populate(ctx)
		return
	}
	b := prepare(ctx)
	if *echo {
		latency(ctx, b)
		return
	}
	if *crash {
		faults(ctx, b)
		return
	}
	var opened, frames, bytes, errs, lost atomic.Int64
	end := time.Now().Add(*length)
	line := func(what string) {
		gm, gf := usage("gateway")
		pm, pf := usage("portal")
		fmt.Printf("%-8s passerelle %4d Mio %3d fd | portail %4d Mio %3d fd | sessions %5d, images %8d, %6d Mio, erreurs %d, longues coupées %d\n",
			what, gm, gf, pm, pf, opened.Load(), frames.Load(), bytes.Load()>>20, errs.Load(), lost.Load())
	}
	line("avant")
	var wg sync.WaitGroup
	for i := range 16 {
		long := i < 4
		wg.Go(func() {
			for time.Now().Before(end) {
				grant := int64(900)
				if long {
					grant = 901
				}
				c, cancel := context.WithDeadline(ctx, end.Add(10*time.Second))
				v, err := b.open(c, i%4, grant)
				if err == nil {
					opened.Add(1)
					err = v.ask(0)
				}
				for n := 0; err == nil && time.Now().Before(end) && (long || n < 40); n++ {
					var s int64
					if s, err = v.frame(); err == nil {
						frames.Add(1)
						bytes.Add(s)
						if n%20 == 10 { // une frappe de temps en temps : la session reste active
							v.c.Write([]byte{4, 1, 0, 0, 0, 0, 0xff, 0xe1, 4, 0, 0, 0, 0, 0, 0xff, 0xe1})
						}
						err = v.ask(1)
					}
				}
				if err != nil {
					errs.Add(1)
					if long {
						lost.Add(1)
					}
					log.Print("session : ", err)
					time.Sleep(200 * time.Millisecond)
				}
				if v != nil {
					v.c.Close()
				}
				cancel()
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	step := max(*length/10, 5*time.Second)
	for start := time.Now(); ; {
		select {
		case <-time.After(step):
			line(time.Since(start).Round(time.Second).String())
			continue
		case <-done:
		}
		break
	}
	time.Sleep(6 * time.Second)
	line("après")
	var open int
	b.d.QueryRow(`SELECT count(*) FROM vnc_sessions WHERE ended IS NULL`).Scan(&open)
	fmt.Println("sessions restées ouvertes en base :", open)
	if errs.Load() > 0 || open > 0 {
		os.Exit(1)
	}
}

// latency compare, en direct puis par le bastion, le temps entre une frappe et l'image qui la montre.
func latency(ctx context.Context, b *bench) {
	pass := strings.TrimSpace(string(must(os.ReadFile(filepath.Join(*dir, "vncpass")))))
	raw := must(net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", *target)))
	_, init, _, _, err := rfb.Connect(raw, rfb.Options{Mode: "vnc", Password: pass})
	if err != nil {
		log.Fatal(err)
	}
	direct := must(newViewer(raw, init))
	via := must(b.open(ctx, 0, 900))
	for name, v := range map[string]*viewer{"direct": direct, "par le bastion": via} {
		v.ask(0)
		must(v.frame())
		// Un clic dans la fenêtre du poste donne le clavier au terminal.
		v.c.Write([]byte{5, 1, 1, 44, 0, 200, 5, 0, 1, 44, 0, 200})
		time.Sleep(300 * time.Millisecond)
		v.ask(1)
		var ms []float64
		for i := range 200 {
			t := time.Now()
			k := byte('a' + i%26)
			v.c.Write([]byte{4, 1, 0, 0, 0, 0, 0, k, 4, 0, 0, 0, 0, 0, 0, k})
			must(v.frame())
			ms = append(ms, float64(time.Since(t).Microseconds())/1000)
			v.ask(1)
			time.Sleep(5 * time.Millisecond)
		}
		v.c.Close()
		slices.Sort(ms)
		fmt.Printf("%-15s médiane %.1f ms, 95 %% sous %.1f ms, pire %.1f ms\n", name, ms[100], ms[190], ms[199])
	}
}
