// Package fond traite l'image du fond de la page de connexion. Seules les images PNG, JPEG et WebP
// passent, reconnues par leur contenu (jamais par l'extension) ; SVG et GIF sont refusés. L'image est
// TOUJOURS réencodée (métadonnées retirées, EXIF compris), réduite si elle est trop grande, et ses
// dimensions sont lues et bornées AVANT tout décodage (bombe de décompression). Les décodages
// simultanés sont limités.
//
// Le traitement tourne dans le portail, jamais dans la passerelle : un décodeur d'images lit des octets
// venus de l'extérieur, et le processus qui détient la clé du coffre n'a pas à en porter le risque.
package fond

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"runtime/debug"

	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp" // décodeur WebP, enregistré pour image.DecodeConfig et image.Decode
)

const (
	MaxFichier = 8 << 20    // octets acceptés pour l'image d'origine
	MaxCote    = 8000       // plus grande dimension d'origine acceptée (pixels)
	MaxPixels  = 16_000_000 // largeur × hauteur d'origine acceptés : un décodage tient dans la mémoire du portail (512 Mio)
	MaxRendu   = 1920       // plus grand côté de l'image conservée
	MaxSortie  = 1 << 20    // au-delà de cette taille en PNG, on réencode en JPEG
	decodages  = 1          // un seul décodage à la fois ; un de plus est refusé, sans file d'attente
)

var sem = make(chan struct{}, decodages)

var (
	ErrFormat     = errors.New("format refusé : seuls PNG, JPEG et WebP sont acceptés")
	ErrDimensions = errors.New("dimensions refusées : image trop grande")
	ErrOccupe     = errors.New("traitement d'images en cours : réessayez dans un instant")
)

// formatDe reconnaît PNG, JPEG et WebP par leurs premiers octets. Tout le reste, dont SVG et GIF, est
// refusé.
func formatDe(d []byte) bool {
	switch {
	case bytes.HasPrefix(d, []byte("\x89PNG\r\n\x1a\n")):
		return true
	case bytes.HasPrefix(d, []byte{0xFF, 0xD8, 0xFF}):
		return true
	case len(d) >= 12 && bytes.Equal(d[:4], []byte("RIFF")) && bytes.Equal(d[8:12], []byte("WEBP")):
		return true
	}
	return false
}

// Traiter valide et réencode une image. Renvoie les octets sûrs et leur type (image/png ou
// image/jpeg). Une erreur signifie que rien ne doit être enregistré.
func Traiter(data []byte) (out []byte, typ string, err error) {
	if len(data) == 0 {
		return nil, "", errors.New("fichier vide")
	}
	if len(data) > MaxFichier {
		return nil, "", fmt.Errorf("fichier trop grand (plus de %d Mio)", MaxFichier>>20)
	}
	if !formatDe(data) {
		return nil, "", ErrFormat
	}
	// Dimensions lues dans l'en-tête, AVANT tout décodage.
	cfg, nom, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, "", fmt.Errorf("image illisible : %w", err)
	}
	if nom != "png" && nom != "jpeg" && nom != "webp" {
		return nil, "", ErrFormat
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > MaxCote || cfg.Height > MaxCote ||
		int64(cfg.Width)*int64(cfg.Height) > MaxPixels {
		return nil, "", ErrDimensions
	}

	select {
	case sem <- struct{}{}:
		defer func() {
			debug.FreeOSMemory() // rendre la mémoire du décodage avant d'en accepter un autre
			<-sem
		}()
	default:
		return nil, "", ErrOccupe
	}
	img, err := decoder(data)
	if err != nil {
		return nil, "", fmt.Errorf("image rejetée (tronquée ou corrompue) : %w", err)
	}
	img = reduire(img)

	// PNG d'abord (transparence conservée), JPEG sur fond blanc si le PNG est trop lourd.
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, "", err
	}
	if buf.Len() <= MaxSortie {
		return buf.Bytes(), "image/png", nil
	}
	blanc := image.NewRGBA(img.Bounds())
	draw.Draw(blanc, blanc.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	draw.Draw(blanc, blanc.Bounds(), img, img.Bounds().Min, draw.Over)
	buf.Reset()
	if err := jpeg.Encode(&buf, blanc, &jpeg.Options{Quality: 82}); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), "image/jpeg", nil
}

// decoder décode l'image ; une panique d'un décodeur est transformée en erreur (données non fiables).
func decoder(data []byte) (img image.Image, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("décodage interrompu : %v", r)
		}
	}()
	img, _, err = image.Decode(bytes.NewReader(data))
	return img, err
}

// reduire ramène le plus grand côté à MaxRendu, sans agrandir.
func reduire(img image.Image) image.Image {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	m := max(w, h)
	if m <= MaxRendu {
		return img
	}
	nw, nh := w*MaxRendu/m, h*MaxRendu/m
	dst := image.NewRGBA(image.Rect(0, 0, max(nw, 1), max(nh, 1)))
	draw.CatmullRom.Scale(dst, dst.Bounds(), img, b, draw.Over, nil)
	return dst
}
