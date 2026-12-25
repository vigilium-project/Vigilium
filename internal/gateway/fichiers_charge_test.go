package gateway

import (
	"bytes"
	"net"
	"net/http"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/access"
)

// depotVide attend que le dépôt (dir) devienne vide, dans un délai borné, et renvoie true s'il l'est.
// La suppression du fichier déposé est faite par un defer du handler (g.depot.supprimer) qui s'exécute
// au retour de la requête : le client HTTP, lui, a fini de lire le corps (Content-Length connu) juste
// AVANT ce defer. On tolère donc cette retombée asynchrone — tout en détectant une vraie fuite, car
// l'attente échoue si le dépôt ne se vide pas avant l'échéance.
func depotVide(dir string) bool {
	deadline := time.Now().Add(3 * time.Second)
	for {
		if ents, err := os.ReadDir(dir); err == nil && len(ents) == 0 {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

// goroutinesStables attend que le nombre de goroutines redescende sous base+marge après un GC, puis
// renvoie la dernière mesure. Tolère la retombée asynchrone des connexions keep-alive et des
// goroutines de service de httptest, qui ne disparaissent pas instantanément.
func goroutinesStables(base, marge int) int {
	var n int
	for range 100 {
		runtime.GC()
		if n = runtime.NumGoroutine(); n <= base+marge {
			return n
		}
		time.Sleep(50 * time.Millisecond)
	}
	return n
}

// TestFichierEndurance enchaîne un grand nombre de transferts d'affilée — envois PUIS réceptions —
// via le harnais, et vérifie APRÈS qu'aucune ressource ne fuit : le dépôt (FichierDir) se vide
// entre CHAQUE transfert et à la fin, et le nombre de goroutines ne dérive pas. Les charges sont de
// petite taille pour tenir dans le budget disque/CPU du conteneur.
func TestFichierEndurance(t *testing.T) {
	const tours = 200
	e := setup(t)

	portEnvoi, recu := e.cibleFichier()
	contenuRecep := bytes.Repeat([]byte("recep-"), 200) // ~1,2 Ko, un seul bloc
	portRecep := e.cibleFTServie(func(c net.Conn) { servirReception(c, contenuRecep) })

	e.exec(`UPDATE grants SET features=? WHERE id=1`, access.FileSend|access.FileRecv)
	e.g.FichierDir = t.TempDir()
	e.g.FichierCap = 1 << 20
	e.g.FichierQuota = 4 << 20
	if err := e.g.PreparerFichiers(); err != nil {
		t.Fatal(err)
	}

	// Mesure de référence APRÈS la mise en place : inclut les deux boucles d'acceptation des postes
	// simulés et la goroutine de base du serveur httptest.
	runtime.GC()
	g0 := runtime.NumGoroutine()

	// ---- Phase 1 : envois (dépôt -> poste).
	e.exec(`UPDATE machines SET port=? WHERE id=1`, portEnvoi)
	contenu := bytes.Repeat([]byte("end-"), 256) // ~1 Ko, plusieurs blocs côté envoi
	for i := range tours {
		code, corps := e.posterFichier(e.ticket(1, nil), "f.txt", contenu)
		if code != 200 {
			t.Fatalf("envoi %d : code %d : %s", i, code, corps)
		}
		select {
		case got := <-recu:
			if !bytes.Equal(got, contenu) {
				t.Fatalf("envoi %d : le poste a reçu %d octets, attendu %d", i, len(got), len(contenu))
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("envoi %d : le poste n'a rien reçu", i)
		}
		if !depotVide(e.g.FichierDir) {
			t.Fatalf("envoi %d : le dépôt ne s'est pas vidé", i)
		}
	}

	// ---- Phase 2 : réceptions (poste -> dépôt -> navigateur).
	e.exec(`UPDATE machines SET port=? WHERE id=1`, portRecep)
	for i := range tours {
		code, corps, _ := e.getFichier(e.ticket(1, nil), "export.bin")
		if code != 200 {
			t.Fatalf("réception %d : code %d : %s", i, code, corps)
		}
		if corps != string(contenuRecep) {
			t.Fatalf("réception %d : navigateur a reçu %d octets, attendu %d", i, len(corps), len(contenuRecep))
		}
		if !depotVide(e.g.FichierDir) {
			t.Fatalf("réception %d : le dépôt ne s'est pas vidé", i)
		}
	}

	// Le dépôt doit être vide à la fin.
	if !depotVide(e.g.FichierDir) {
		t.Errorf("dépôt non vide après %d transferts", 2*tours)
	}
	if u, err := e.g.depot.usage(); err != nil || u != 0 {
		t.Errorf("usage du dépôt = %d (err %v), attendu 0", u, err)
	}

	// Pas de dérive des goroutines : on libère les connexions keep-alive du client, puis on laisse
	// les goroutines de service retomber avant de comparer.
	http.DefaultClient.CloseIdleConnections()
	if g1 := goroutinesStables(g0, 10); g1 > g0+10 {
		t.Errorf("dérive de goroutines : %d avant, %d après (%d transferts)", g0, g1, 2*tours)
	}
}

// TestFichierChargeParallele lance plusieurs envois EN PARALLÈLE via le harnais et vérifie que le
// dépôt sérialise correctement par son mutex : aucune course sous -race, comptabilité du quota
// cohérente (usage final nul), et état propre à la fin (dépôt vide). Le quota est dimensionné pour
// loger les fichiers concurrents simultanément, ce qui laisse apparaître une vraie contention.
func TestFichierChargeParallele(t *testing.T) {
	const n = 20
	e := setup(t)
	port, recu := e.cibleFichier()
	e.exec(`UPDATE machines SET port=? WHERE id=1`, port)
	e.exec(`UPDATE grants SET features=? WHERE id=1`, access.FileSend)
	e.g.FichierDir = t.TempDir()
	e.g.FichierCap = 1 << 20
	e.g.FichierQuota = 8 << 20 // de quoi loger les n fichiers présents en même temps
	if err := e.g.PreparerFichiers(); err != nil {
		t.Fatal(err)
	}

	contenu := bytes.Repeat([]byte("c"), 2048)

	// Les tickets (e.ticket/e.exec) sont créés d'avance dans la goroutine de test : t.Fatal et la
	// connexion de test ne sont sûrs qu'ici, pas dans les goroutines lancées plus bas.
	tickets := make([]string, n)
	for i := range tickets {
		tickets[i] = e.ticket(1, nil)
	}

	// Draineur : le canal recu du poste simulé est de capacité 1 ; sans consommateur concurrent, les
	// postes se bloqueraient sur l'envoi et feraient fuir des goroutines. Il collecte n tailles reçues.
	recues := make([]int, 0, n)
	var drain sync.WaitGroup
	drain.Add(1)
	go func() {
		defer drain.Done()
		for range n {
			select {
			case got := <-recu:
				recues = append(recues, len(got))
			case <-time.After(15 * time.Second):
				return
			}
		}
	}()

	codes := make([]int, n)
	corps := make([]string, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i], corps[i] = e.posterFichier(tickets[i], "p.txt", contenu)
		}(i)
	}
	wg.Wait()
	drain.Wait()

	ok := 0
	for i, c := range codes {
		if c == 200 {
			ok++
		} else {
			t.Logf("envoi %d : code %d : %s", i, c, corps[i])
		}
	}
	if ok != n {
		t.Fatalf("%d/%d envois parallèles en 200 : %v", ok, n, codes)
	}
	if len(recues) != n {
		t.Fatalf("%d fichiers reçus par les postes, attendu %d", len(recues), n)
	}
	for _, l := range recues {
		if l != len(contenu) {
			t.Errorf("un poste a reçu %d octets, attendu %d", l, len(contenu))
		}
	}

	// État final propre : le dépôt se vide (les suppressions sont des defer des handlers, qui peuvent
	// s'exécuter juste après que le client a vu la réponse) et sa comptabilité du quota revient à zéro.
	if !depotVide(e.g.FichierDir) {
		t.Errorf("dépôt non vide après la charge")
	}
	if u, err := e.g.depot.usage(); err != nil || u != 0 {
		t.Errorf("usage du dépôt = %d (err %v), attendu 0", u, err)
	}
}
