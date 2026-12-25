package portal

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vigilium-project/vigilium/internal/auth"
)

func siteRotation(t *testing.T) (*site, string) {
	s := setup(t)
	s.p.Rotation = true
	u := s.user(1, 6, auth.StageFull)
	s.exec(`INSERT INTO accounts(id,name,username,networks,secret_enc) VALUES(1,'srv','svc','10.0.0.0/24',x'01')`)
	s.exec(`INSERT INTO machines(id,name,host,port,auth,allow_weak,kind,account_id) VALUES(1,'srv','10.0.0.9',22,'none',0,'ssh',1)`)
	return s, u
}

// Une rotation est plus longue que les autres appels : le portail l'attend, sans dépasser le délai
// d'écriture du serveur web, et n'annonce pas d'échec s'il renonce avant la passerelle.
func TestRotationDelaiPortail(t *testing.T) {
	s, u := siteRotation(t)
	var reste time.Duration
	s.p.gw = &http.Client{Transport: fausse(func(r *http.Request) (*http.Response, error) {
		d, _ := r.Context().Deadline()
		reste = time.Until(d)
		return nil, context.DeadlineExceeded
	})}
	w := s.do(u, "POST", "/targets/1/rotate", "motif=x&code=123456")
	if w.Code != 303 || w.Header().Get("Location") != "/targets/1" {
		t.Fatalf("retour attendu sur la fiche : %d %q", w.Code, w.Header().Get("Location"))
	}
	if reste < 50*time.Second || reste >= 60*time.Second {
		t.Errorf("délai laissé à la passerelle : %v", reste)
	}
	if msg := s.flash(u); !strings.Contains(msg, "continue peut-être") {
		t.Errorf("message %q", msg)
	}
}

// L'identifiant ne change pas pendant qu'une rotation est en attente, et la fiche signale l'attente.
func TestIdentifiantPendantUneAttente(t *testing.T) {
	s, u := siteRotation(t)
	s.p.gw = &http.Client{Transport: fausse(func(*http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		w.WriteString("{}")
		return w.Result(), nil
	})}
	if w := s.do(u, "GET", "/targets/1", ""); w.Code != 200 || strings.Contains(w.Body.String(), "pas terminée") {
		t.Fatalf("attente signalée à tort (%d)", w.Code)
	}
	s.exec(`UPDATE accounts SET secret_pending_enc=x'02'`)
	if w := s.do(u, "GET", "/targets/1", ""); !strings.Contains(w.Body.String(), "pas terminée") {
		t.Error("attente non signalée sur la fiche")
	}
	s.do(u, "POST", "/targets/1", "do=creds&acc_user=autre")
	if msg := s.flash(u); !strings.Contains(msg, "en attente") {
		t.Errorf("message %q", msg)
	}
	if n := s.nombre(`SELECT count(*) FROM accounts WHERE username='svc' AND secret_enc IS NOT NULL`); n != 1 {
		t.Fatal("identifiant changé malgré l'attente")
	}
	s.exec(`UPDATE accounts SET secret_pending_enc=NULL`)
	s.do(u, "POST", "/targets/1", "do=creds&acc_user=autre")
	if n := s.nombre(`SELECT count(*) FROM accounts WHERE username='autre' AND secret_enc IS NULL`); n != 1 {
		t.Fatal("identifiant non changé, ou ancien secret gardé")
	}
}
