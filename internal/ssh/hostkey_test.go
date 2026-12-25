package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/vigilium-project/vigilium/internal/db"
)

// cleHote génère une clé d'hôte SSH en mémoire pour les tests.
func cleHote(t *testing.T) gossh.PublicKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer.PublicKey()
}

// memStore est un magasin en mémoire, protégé par mutex, pour tester la logique pure.
type memStore struct {
	mu       sync.Mutex
	m        map[int64][]byte
	pins     int
	errKnown error
	errPin   error
}

func newMem() *memStore { return &memStore{m: map[int64][]byte{}} }

func (s *memStore) Known(_ context.Context, id int64) ([]byte, bool, error) {
	if s.errKnown != nil {
		return nil, false, s.errKnown
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.m[id]
	return k, ok, nil
}

func (s *memStore) Pin(_ context.Context, id int64, _ string, key []byte, _ string, _ time.Time) error {
	if s.errPin != nil {
		return s.errPin
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[id]; ok {
		return ErrDejaEpinglee
	}
	s.m[id] = append([]byte(nil), key...)
	s.pins++
	return nil
}

// auditRec recueille les évènements d'audit émis par VerifierCle.
type auditRec struct {
	mu sync.Mutex
	ev []string
}

func (a *auditRec) log(event, _ string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ev = append(a.ev, event)
}

func (a *auditRec) has(event string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.ev {
		if e == event {
			return true
		}
	}
	return false
}

// À la première connexion, la clé est épinglée et acceptée (TOFU).
func TestEpinglagePremiereConnexion(t *testing.T) {
	st := newMem()
	a := &auditRec{}
	key := cleHote(t)
	cb := VerifierCle(context.Background(), st, 7, "poste-test", a.log)
	if err := cb("poste-test:22", nil, key); err != nil {
		t.Fatalf("première connexion refusée : %v", err)
	}
	stored, ok, _ := st.Known(context.Background(), 7)
	if !ok {
		t.Fatal("la clé n'a pas été épinglée")
	}
	if string(stored) != string(key.Marshal()) {
		t.Fatal("la clé épinglée ne correspond pas à la clé présentée")
	}
	if !a.has("ssh.cle_epinglee") {
		t.Fatal("évènement d'épinglage non journalisé")
	}
}

// Une connexion suivante avec la même clé est acceptée, sans nouvel épinglage.
func TestMemeCleAcceptee(t *testing.T) {
	st := newMem()
	key := cleHote(t)
	cb := VerifierCle(context.Background(), st, 1, "m", nil)
	if err := cb("m:22", nil, key); err != nil {
		t.Fatalf("premier appel : %v", err)
	}
	if err := cb("m:22", nil, key); err != nil {
		t.Fatalf("second appel avec la même clé refusé : %v", err)
	}
	if st.pins != 1 {
		t.Fatalf("épinglages = %d, attendu 1", st.pins)
	}
}

// Une clé différente de la clé épinglée est refusée et le magasin n'est pas modifié.
func TestCleChangeeRefusee(t *testing.T) {
	st := newMem()
	a := &auditRec{}
	bonne, mauvaise := cleHote(t), cleHote(t)
	cb := VerifierCle(context.Background(), st, 3, "cible", a.log)
	if err := cb("cible:22", nil, bonne); err != nil {
		t.Fatalf("épinglage initial : %v", err)
	}
	err := cb("cible:22", nil, mauvaise)
	if err == nil {
		t.Fatal("une clé d'hôte différente a été acceptée")
	}
	if err != ErrCleChangee {
		t.Fatalf("erreur = %v, attendu ErrCleChangee", err)
	}
	stored, _, _ := st.Known(context.Background(), 3)
	if string(stored) != string(bonne.Marshal()) {
		t.Fatal("le magasin a été modifié par une clé refusée")
	}
	if !a.has("ssh.cle_refusee") {
		t.Fatal("refus non journalisé")
	}
}

// Si le magasin échoue, la connexion est refusée (jamais d'acceptation par défaut).
func TestMagasinEnErreurRefuse(t *testing.T) {
	st := newMem()
	st.errKnown = context.DeadlineExceeded
	cb := VerifierCle(context.Background(), st, 1, "m", nil)
	if err := cb("m:22", nil, cleHote(t)); err == nil {
		t.Fatal("magasin en erreur : la connexion aurait dû être refusée")
	}
}

// Deux premières connexions concurrentes avec la même clé : une seule épingle, les deux
// sont acceptées. À exécuter sous -race.
func TestCoursePremieresConnexions(t *testing.T) {
	st := newMem()
	key := cleHote(t)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cb := VerifierCle(context.Background(), st, 42, "m", nil)
			errs[i] = cb("m:22", nil, key)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("connexion concurrente %d refusée : %v", i, err)
		}
	}
	if st.pins != 1 {
		t.Fatalf("épinglages = %d, attendu 1 (une seule première connexion gagne la course)", st.pins)
	}
}

// Intégration : le magasin sur base épingle, relit, et refuse un second épinglage.
func TestDBStore(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Exec(`INSERT INTO machines(id,name,host,port,auth) VALUES(1,'m','h',22,'vnc')`); err != nil {
		t.Fatal(err)
	}
	st := DBStore{DB: d}
	ctx := context.Background()
	if _, ok, err := st.Known(ctx, 1); err != nil || ok {
		t.Fatalf("Known sur magasin vide : ok=%v err=%v", ok, err)
	}
	key := cleHote(t)
	if err := st.Pin(ctx, 1, key.Type(), key.Marshal(), gossh.FingerprintSHA256(key), time.Now()); err != nil {
		t.Fatalf("Pin : %v", err)
	}
	got, ok, err := st.Known(ctx, 1)
	if err != nil || !ok {
		t.Fatalf("Known après Pin : ok=%v err=%v", ok, err)
	}
	if string(got) != string(key.Marshal()) {
		t.Fatal("la clé relue ne correspond pas à la clé épinglée")
	}
	if err := st.Pin(ctx, 1, key.Type(), key.Marshal(), gossh.FingerprintSHA256(key), time.Now()); err != ErrDejaEpinglee {
		t.Fatalf("second Pin = %v, attendu ErrDejaEpinglee", err)
	}
	// Bout en bout : le callback accepte la clé épinglée et refuse une autre.
	cb := VerifierCle(ctx, st, 1, "m", nil)
	if err := cb("m:22", nil, key); err != nil {
		t.Fatalf("callback sur clé épinglée : %v", err)
	}
	if err := cb("m:22", nil, cleHote(t)); err != ErrCleChangee {
		t.Fatalf("callback sur clé changée = %v, attendu ErrCleChangee", err)
	}
}
