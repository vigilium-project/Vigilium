package ssh

import (
	"bytes"
	"encoding/binary"
	"testing"
	"testing/iotest"
)

// Le compteur suit les paquets quelle que soit la façon dont ils arrivent, sans rien changer au flux.
func TestCompteurNoms(t *testing.T) {
	paquet := func(corps ...byte) []byte {
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(corps))), corps...)
	}
	noms := func(n uint32, suite int) []byte {
		c := binary.BigEndian.AppendUint32([]byte{paquetNoms, 0, 0, 0, 1}, n)
		return paquet(append(c, make([]byte, suite)...)...)
	}
	var flux []byte
	for _, p := range [][]byte{paquet(2, 0, 0, 0, 3), paquet(), noms(7, 300), paquet(paquetNoms, 1), paquet(101), noms(5, 0), paquet(103, paquetNoms, 0, 0, 0, 0, 9, 9, 9, 9)} {
		flux = append(flux, p...)
	}
	for nom, r := range map[string]func() *compteurNoms{
		"d'un bloc":         func() *compteurNoms { return &compteurNoms{r: bytes.NewReader(flux)} },
		"octet par octet":   func() *compteurNoms { return &compteurNoms{r: iotest.OneByteReader(bytes.NewReader(flux))} },
		"par demi-lectures": func() *compteurNoms { return &compteurNoms{r: iotest.HalfReader(bytes.NewReader(flux))} },
	} {
		n, depasse := r(), 0
		n.borner(11, func() { depasse++ })
		var out bytes.Buffer
		if _, err := out.ReadFrom(n); err != nil || !bytes.Equal(out.Bytes(), flux) {
			t.Fatalf("%s : flux modifié (%v)", nom, err)
		}
		if n.noms.Load() != 12 || depasse != 1 {
			t.Errorf("%s : %d noms, %d dépassement(s) ; attendu 12 et 1", nom, n.noms.Load(), depasse)
		}
	}
}
