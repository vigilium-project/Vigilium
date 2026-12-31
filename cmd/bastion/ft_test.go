package main

import "testing"

// TestCapFichier garde le défaut du transfert de fichiers : 100 Mio sans réglage, 0 coupe le
// transfert, une valeur posée est respectée.
func TestCapFichier(t *testing.T) {
	t.Setenv("BASTION_FT_CAP", "")
	if got := capFichier(); got != 100<<20 {
		t.Errorf("défaut : %d, attendu %d", got, 100<<20)
	}
	t.Setenv("BASTION_FT_CAP", "0")
	if got := capFichier(); got != 0 {
		t.Errorf("0 : %d, attendu 0 (transfert coupé)", got)
	}
	t.Setenv("BASTION_FT_CAP", "5")
	if got := capFichier(); got != 5<<20 {
		t.Errorf("5 : %d, attendu %d", got, 5<<20)
	}
}
