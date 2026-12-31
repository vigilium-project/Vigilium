package fond

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/jpeg"
	"image/png"
	"os"
	"testing"
)

func pngDe(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for i := range img.Pix {
		img.Pix[i] = uint8(i)
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// pngAvecCotes réécrit l'en-tête IHDR d'un PNG pour annoncer des dimensions données (CRC recalculé).
func pngAvecCotes(t *testing.T, w, h uint32) []byte {
	t.Helper()
	d := pngDe(t, 1, 1)
	binary.BigEndian.PutUint32(d[16:], w)
	binary.BigEndian.PutUint32(d[20:], h)
	binary.BigEndian.PutUint32(d[29:], crc32.ChecksumIEEE(d[12:29]))
	return d
}

func TestTraiterAccepteEtReencode(t *testing.T) {
	out, typ, err := Traiter(pngDe(t, 120, 80))
	if err != nil || typ != "image/png" {
		t.Fatalf("PNG valide refusé : %v (%s)", err, typ)
	}
	if _, err := png.Decode(bytes.NewReader(out)); err != nil {
		t.Fatalf("sortie non PNG : %v", err)
	}
}

func TestTraiterWebP(t *testing.T) {
	data, err := os.ReadFile("testdata/petit.webp")
	if err != nil {
		t.Fatal(err)
	}
	out, typ, err := Traiter(data)
	if err != nil {
		t.Fatalf("WebP valide refusé : %v", err)
	}
	if typ != "image/png" || !bytes.HasPrefix(out, []byte("\x89PNG")) {
		t.Fatalf("WebP non réencodé en PNG : %s", typ)
	}
}

func TestTraiterRefuseFormatsParContenu(t *testing.T) {
	cas := map[string][]byte{
		"SVG déguisé en PNG": []byte(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`),
		"GIF":                []byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"),
		"texte":              []byte("pas une image du tout"),
	}
	for nom, d := range cas {
		if _, _, err := Traiter(d); err == nil {
			t.Errorf("%s accepté", nom)
		}
	}
}

func TestTraiterRefuseImageTronquee(t *testing.T) {
	d := pngDe(t, 200, 200)
	if _, _, err := Traiter(d[:len(d)/2]); err == nil {
		t.Error("image tronquée acceptée")
	}
}

func TestTraiterBorneLesDimensionsAvantDecodage(t *testing.T) {
	// L'en-tête annonce 30000 x 30000 : refus sur les dimensions, sans décoder les pixels.
	if _, _, err := Traiter(pngAvecCotes(t, 30000, 30000)); err != ErrDimensions {
		t.Errorf("dimensions énormes : erreur %v, attendu ErrDimensions", err)
	}
	if _, _, err := Traiter(pngAvecCotes(t, 7000, 7000)); err != ErrDimensions {
		t.Errorf("49 Mpx au-delà de la borne : erreur %v, attendu ErrDimensions", err)
	}
}

func TestTraiterRefuseTropGrand(t *testing.T) {
	if _, _, err := Traiter(bytes.Repeat([]byte{0x89}, MaxFichier+1)); err == nil {
		t.Error("fichier au-delà du plafond accepté")
	}
}

func TestTraiterSupprimeLExif(t *testing.T) {
	var b bytes.Buffer
	if err := jpeg.Encode(&b, image.NewGray(image.Rect(0, 0, 16, 16)), nil); err != nil {
		t.Fatal(err)
	}
	src := b.Bytes()
	// Segment APP1 « Exif » avec une mention lisible, inséré juste après le marqueur SOI.
	charge := append([]byte("Exif\x00\x00"), []byte("auteur-secret")...)
	seg := append([]byte{0xFF, 0xE1}, make([]byte, 2)...)
	binary.BigEndian.PutUint16(seg[2:], uint16(len(charge)+2))
	seg = append(seg, charge...)
	avec := append(append(append([]byte{}, src[:2]...), seg...), src[2:]...)
	if !bytes.Contains(avec, []byte("auteur-secret")) {
		t.Fatal("précondition : mention EXIF absente de l'entrée")
	}
	out, _, err := Traiter(avec)
	if err != nil {
		t.Fatalf("JPEG avec EXIF refusé : %v", err)
	}
	if bytes.Contains(out, []byte("auteur-secret")) || bytes.Contains(out, []byte("Exif")) {
		t.Error("métadonnées EXIF conservées dans la sortie")
	}
}

func TestTraiterReduitLesGrandesImages(t *testing.T) {
	out, _, err := Traiter(pngDe(t, 3000, 1000))
	if err != nil {
		t.Fatal(err)
	}
	img, _, err := image.DecodeConfig(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if img.Width > MaxRendu || img.Height > MaxRendu || img.Width != MaxRendu {
		t.Errorf("réduction : %dx%d, attendu largeur %d au plus", img.Width, img.Height, MaxRendu)
	}
}

func TestTraiterLimiteLesDecodagesSimultanes(t *testing.T) {
	for i := 0; i < decodages; i++ {
		sem <- struct{}{}
	}
	defer func() {
		for i := 0; i < decodages; i++ {
			<-sem
		}
	}()
	if _, _, err := Traiter(pngDe(t, 10, 10)); err != ErrOccupe {
		t.Errorf("décodage au-delà de la limite : erreur %v, attendu ErrOccupe", err)
	}
}
