package rfb

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

var jour = time.Date(2026, 12, 31, 9, 5, 0, 0, time.UTC)

func TestFichierConstruction(t *testing.T) {
	// Offre d'envoi : en-tête 12 o (type 7, ct 8, param 0, size=taille basse, length=len(nom))
	// + nom + sizeH (taille haute, 4 o hors length). Taille > 4 Go pour vérifier bas/haut.
	var taille uint64 = 0x0000000100000005 // haut = 1, bas = 5
	// + « ,date » pour que le poste ne coupe pas le nom à sa propre virgule.
	got := ftOffer([]byte(`C:\a,b.txt`), taille, jour)
	want := append([]byte{7, 8, 0, 0, 0, 0, 0, 5, 0, 0, 0, 27}, `C:\a,b.txt,12/31/2026 09:05`...)
	want = append(want, 0, 0, 0, 1)
	if !bytes.Equal(got, want) {
		t.Fatalf("offre : %v", got)
	}
	// Bloc non compressé : size 0, length = taille des données, puis les données.
	if got := ftFilePacketMsg([]byte{1, 2, 3}); !bytes.Equal(got, []byte{7, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3}) {
		t.Fatalf("bloc : %v", got)
	}
	// Fin de fichier : en-tête seul, zéros après type et contentType.
	if got := ftEndOfFileMsg(); !bytes.Equal(got, []byte{7, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) {
		t.Fatalf("fin : %v", got)
	}
	// Demande de téléchargement : ct 3, size 0 (non compressé), length = len(nom), nom.
	if got := ftRequestMsg([]byte("a")); !bytes.Equal(got, []byte{7, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 'a'}) {
		t.Fatalf("demande : %v", got)
	}
}

// --- Faux serveur de réception (rôle serveur UltraVNC), pour tester Envoyer ---

// lireOffreServeur lit une offre d'envoi (en-tête + nom + sizeH) et renvoie le nom et la taille.
func lireOffreServeur(r io.Reader) (string, uint64, error) {
	var e [12]byte
	if _, err := io.ReadFull(r, e[:]); err != nil {
		return "", 0, err
	}
	if e[0] != ftType || e[1] != ftFileOffer {
		return "", 0, fmt.Errorf("pas une offre : type=%d ct=%d", e[0], e[1])
	}
	sizeL := binary.BigEndian.Uint32(e[4:8])
	length := binary.BigEndian.Uint32(e[8:12])
	nom := make([]byte, length)
	if _, err := io.ReadFull(r, nom); err != nil {
		return "", 0, err
	}
	var sizeH [4]byte
	if _, err := io.ReadFull(r, sizeH[:]); err != nil {
		return "", 0, err
	}
	taille := uint64(binary.BigEndian.Uint32(sizeH[:]))<<32 | uint64(sizeL)
	return string(nom), taille, nil
}

// accepter envoie un FileAcceptHeader : feu vert (dwDstSize 0) + nom de destination.
func accepter(w io.Writer, nom string) error {
	if _, err := w.Write(ftHeader(ftFileAccept, 0, 0, uint32(len(nom)))); err != nil {
		return err
	}
	_, err := io.WriteString(w, nom)
	return err
}

// lireBlocsServeur lit les FilePacket jusqu'à EndOfFile et renvoie les octets reçus.
func lireBlocsServeur(r io.Reader) ([]byte, error) {
	var recu []byte
	for {
		var e [12]byte
		if _, err := io.ReadFull(r, e[:]); err != nil {
			return nil, err
		}
		if e[0] != ftType {
			return nil, fmt.Errorf("type inattendu %d", e[0])
		}
		switch e[1] {
		case ftFilePacket:
			n := binary.BigEndian.Uint32(e[8:12])
			b := make([]byte, n)
			if _, err := io.ReadFull(r, b); err != nil {
				return nil, err
			}
			recu = append(recu, b...)
		case ftEndOfFile:
			return recu, nil
		default:
			return nil, fmt.Errorf("message inattendu ct=%d", e[1])
		}
	}
}

type recoit struct {
	recu []byte
	err  error
}

func paire(t *testing.T) (cli, srv net.Conn) {
	t.Helper()
	cli, srv = net.Pipe()
	lim := time.Now().Add(5 * time.Second)
	cli.SetDeadline(lim)
	srv.SetDeadline(lim)
	t.Cleanup(func() { cli.Close(); srv.Close() })
	return
}

func TestEnvoyer(t *testing.T) {
	data := []byte("bonjour, ceci est un fichier de test destiné au poste distant")

	// Cas où le poste accepte : on vérifie les octets reçus. prelude envoie éventuellement
	// des messages avant l'accord (sommes de contrôle, cloche) que le client doit traverser.
	accord := func(t *testing.T, prelude func(w io.Writer) error) {
		t.Helper()
		cli, srv := paire(t)
		ch := make(chan recoit, 1)
		go func() {
			var r recoit
			defer func() { ch <- r }()
			nom, taille, err := lireOffreServeur(srv)
			if err != nil {
				r.err = err
				return
			}
			if nom != "f.txt,12/31/2026 09:05" || taille != uint64(len(data)) {
				r.err = fmt.Errorf("offre : nom=%q taille=%d", nom, taille)
				return
			}
			if prelude != nil {
				if err := prelude(srv); err != nil {
					r.err = err
					return
				}
			}
			if err := accepter(srv, nom); err != nil {
				r.err = err
				return
			}
			r.recu, r.err = lireBlocsServeur(srv)
		}()
		if err := (&Transfert{rw: cli}).Envoyer("f.txt", uint64(len(data)), jour, bytes.NewReader(data)); err != nil {
			t.Fatalf("Envoyer : %v", err)
		}
		r := <-ch
		if r.err != nil {
			t.Fatalf("serveur : %v", r.err)
		}
		if !bytes.Equal(r.recu, data) {
			t.Errorf("octets reçus = %q, attendu %q", r.recu, data)
		}
	}

	t.Run("accord et octets exacts", func(t *testing.T) {
		accord(t, nil)
	})

	t.Run("sommes de contrôle avant l'accord", func(t *testing.T) {
		accord(t, func(w io.Writer) error {
			cs := []byte("sommes de controle factices")
			if _, err := w.Write(ftHeader(ftFileChecksums, 0, uint32(len(cs)), uint32(len(cs)))); err != nil {
				return err
			}
			_, err := w.Write(cs)
			return err
		})
	})

	t.Run("cloche ignorée avant l'accord", func(t *testing.T) {
		accord(t, func(w io.Writer) error {
			_, err := w.Write([]byte{2}) // Bell : un seul octet, sans charge
			return err
		})
	})

	// Cas de refus : le client doit renvoyer ErrTransfertRefuse et ne rien envoyer.
	refus := func(t *testing.T, repondre func(w io.Writer) error) {
		t.Helper()
		cli, srv := paire(t)
		go func() {
			if _, _, err := lireOffreServeur(srv); err != nil {
				return
			}
			repondre(srv)
		}()
		err := (&Transfert{rw: cli}).Envoyer("f.txt", uint64(len(data)), jour, bytes.NewReader(data))
		if !errors.Is(err, ErrTransfertRefuse) {
			t.Fatalf("attendu ErrTransfertRefuse, obtenu %v", err)
		}
	}

	t.Run("refus par accord en erreur", func(t *testing.T) {
		refus(t, func(w io.Writer) error {
			_, err := w.Write(ftHeader(ftFileAccept, 0, ftAcceptErreur, 0))
			return err
		})
	})

	t.Run("refus par abandon", func(t *testing.T) {
		refus(t, func(w io.Writer) error {
			_, err := w.Write(ftHeader(ftAbort, 0, 0, 0))
			return err
		})
	})
}

// --- Faux serveur d'émission (rôle serveur), pour tester Recevoir ---

// lireRequeteServeur lit une demande de téléchargement et renvoie le nom demandé.
func lireRequeteServeur(r io.Reader) (string, error) {
	var e [12]byte
	if _, err := io.ReadFull(r, e[:]); err != nil {
		return "", err
	}
	if e[0] != ftType || e[1] != ftFileRequest {
		return "", fmt.Errorf("pas une demande : type=%d ct=%d", e[0], e[1])
	}
	length := binary.BigEndian.Uint32(e[8:12])
	nom := make([]byte, length)
	if _, err := io.ReadFull(r, nom); err != nil {
		return "", err
	}
	return string(nom), nil
}

// envoyerEnTeteFichier envoie un FileHeader : en-tête (size=taille basse) + nom distant + sizeH.
func envoyerEnTeteFichier(w io.Writer, nomDistant string, taille, sizeH uint32) error {
	if _, err := w.Write(ftHeader(ftFileHeader, 0, taille, uint32(len(nomDistant)))); err != nil {
		return err
	}
	if _, err := io.WriteString(w, nomDistant); err != nil {
		return err
	}
	return binary.Write(w, binary.BigEndian, sizeH)
}

// feuVert attend l'accord du client, sans lequel un vrai poste n'envoie rien.
func feuVert(t *testing.T, r io.Reader) bool {
	var e [12]byte
	if _, err := io.ReadFull(r, e[:]); err != nil || e[1] != ftFileHeader || binary.BigEndian.Uint32(e[4:]) == ftAcceptErreur {
		t.Errorf("feu vert attendu, reçu %v (%v)", e, err)
		return false
	}
	return true
}

// envoyerBlocBrut envoie un FilePacket non compressé (size=0).
func envoyerBlocBrut(w io.Writer, data []byte) error {
	_, err := w.Write(ftFilePacketMsg(data))
	return err
}

// envoyerBlocZlib envoie un FilePacket compressé zlib (size=1, length=taille compressée).
func envoyerBlocZlib(w io.Writer, data []byte) error {
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	if _, err := zw.Write(data); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	p := z.Bytes()
	if _, err := w.Write(ftHeader(ftFilePacket, 0, 1, uint32(len(p)))); err != nil {
		return err
	}
	_, err := w.Write(p)
	return err
}

func TestRecevoir(t *testing.T) {
	data := []byte("contenu du fichier distant, récupéré depuis le poste via le bastion")

	lancer := func(t *testing.T, max int64, serveur func(srv net.Conn)) ([]byte, int64, error) {
		t.Helper()
		cli, srv := paire(t)
		go func() {
			if _, err := lireRequeteServeur(srv); err != nil {
				return
			}
			serveur(srv)
		}()
		var buf bytes.Buffer
		n, err := (&Transfert{rw: cli}).Recevoir("poste.txt", &buf, max)
		return buf.Bytes(), n, err
	}

	t.Run("blocs bruts", func(t *testing.T) {
		recu, n, err := lancer(t, 1<<20, func(srv net.Conn) {
			envoyerEnTeteFichier(srv, "C:\\poste.txt", uint32(len(data)), 0)
			if !feuVert(t, srv) {
				return
			}
			envoyerBlocBrut(srv, data[:10])
			envoyerBlocBrut(srv, data[10:])
			srv.Write(ftEndOfFileMsg())
		})
		if err != nil {
			t.Fatalf("Recevoir : %v", err)
		}
		if n != int64(len(data)) || !bytes.Equal(recu, data) {
			t.Errorf("n=%d recu=%q", n, recu)
		}
	})

	t.Run("bloc compressé zlib", func(t *testing.T) {
		recu, _, err := lancer(t, 1<<20, func(srv net.Conn) {
			envoyerEnTeteFichier(srv, "poste.txt", uint32(len(data)), 0)
			if !feuVert(t, srv) {
				return
			}
			envoyerBlocZlib(srv, data)
			srv.Write(ftEndOfFileMsg())
		})
		if err != nil {
			t.Fatalf("Recevoir : %v", err)
		}
		if !bytes.Equal(recu, data) {
			t.Errorf("recu=%q", recu)
		}
	})

	t.Run("fichier introuvable", func(t *testing.T) {
		_, _, err := lancer(t, 1<<20, func(srv net.Conn) {
			envoyerEnTeteFichier(srv, "poste.txt", 0xFFFFFFFF, 0xFFFFFFFF)
		})
		if !errors.Is(err, ErrTransfertRefuse) {
			t.Fatalf("attendu ErrTransfertRefuse, obtenu %v", err)
		}
	})

	t.Run("taille annoncée au-delà du plafond : rien n'est demandé", func(t *testing.T) {
		_, _, err := lancer(t, 10, func(srv net.Conn) {
			envoyerEnTeteFichier(srv, "poste.txt", uint32(len(data)), 0)
			io.ReadFull(srv, make([]byte, 12)) // renoncement du client
		})
		if !errors.Is(err, ErrPlafond) {
			t.Fatalf("attendu ErrPlafond, obtenu %v", err)
		}
	})

	t.Run("taille annoncée mensongère : coupé au plafond", func(t *testing.T) {
		_, _, err := lancer(t, 10, func(srv net.Conn) {
			envoyerEnTeteFichier(srv, "poste.txt", 5, 0)
			if !feuVert(t, srv) {
				return
			}
			envoyerBlocBrut(srv, data) // plus de 10 octets
			srv.Write(ftEndOfFileMsg())
		})
		if !errors.Is(err, ErrPlafond) {
			t.Fatalf("attendu ErrPlafond, obtenu %v", err)
		}
	})
}

// fauxServeur sert des octets fixés en lecture (les réponses simulées du poste) et jette ce qu'on
// lui écrit (la requête). Il sert à fuzzer Recevoir sans vraie connexion.
type fauxServeur struct{ r *bytes.Reader }

func (f *fauxServeur) Read(p []byte) (int, error)  { return f.r.Read(p) }
func (f *fauxServeur) Write(p []byte) (int, error) { return len(p), nil }

// FuzzRecevoir soumet des réponses de poste arbitraires à Recevoir et vérifie les
// invariants de sûreté : jamais de panique, jamais plus de `max` octets écrits, pas de boucle (la
// fonction retourne toujours), quelle que soit la malformation (en-têtes, flags, longueurs, zlib).
func FuzzRecevoir(f *testing.F) {
	seed := func(build func(*bytes.Buffer)) {
		var b bytes.Buffer
		build(&b)
		f.Add(b.Bytes())
	}
	// En-tête valide + bloc brut + fin.
	seed(func(b *bytes.Buffer) {
		envoyerEnTeteFichier(b, "f", 5, 0)
		envoyerBlocBrut(b, []byte("hello"))
		b.Write(ftEndOfFileMsg())
	})
	// En-tête valide + bloc zlib + fin.
	seed(func(b *bytes.Buffer) {
		envoyerEnTeteFichier(b, "f", 4, 0)
		envoyerBlocZlib(b, []byte("data"))
		b.Write(ftEndOfFileMsg())
	})
	// En-tête d'erreur (fichier introuvable).
	seed(func(b *bytes.Buffer) {
		b.Write(ftHeader(ftFileHeader, 0, ftAcceptErreur, 0))
		binary.Write(b, binary.BigEndian, uint32(ftAcceptErreur))
	})
	// Bloc annoncé au-delà du plafond de bloc.
	seed(func(b *bytes.Buffer) {
		envoyerEnTeteFichier(b, "f", 0, 0)
		b.Write(ftHeader(ftFilePacket, 0, 0, maxBlocFT+1))
	})

	f.Fuzz(func(t *testing.T, data []byte) {
		const max = int64(1 << 16)
		var out bytes.Buffer
		n, err := (&Transfert{rw: &fauxServeur{bytes.NewReader(data)}}).Recevoir("f", &out, max)
		if int64(out.Len()) > max {
			t.Fatalf("écrit %d octets, plafond %d", out.Len(), max)
		}
		if err == nil && n > max {
			t.Fatalf("n=%d au-delà du plafond %d sans erreur", n, max)
		}
		if n < 0 {
			t.Fatalf("n négatif : %d", n)
		}
	})
}
