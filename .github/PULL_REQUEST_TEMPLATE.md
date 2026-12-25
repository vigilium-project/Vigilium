## Ce qui change et pourquoi

<!-- Le besoin, puis la solution. Ticket lié : « Corrige #12 ». -->

## Sécurité

<!-- Règles de docs/architecture/security.md section 2 concernées et comment elles restent respectées, ou « aucune ». -->

## Vérifications

- [ ] `gofmt`, `go vet` et `go test -race ./...` lancés et réussis
- [ ] Un test couvre le changement
- [ ] Migration de base : additive et testée, ou aucune
- [ ] `CHANGELOG.md` et le document concerné à jour si le changement est visible (`bash outils/verifier-doc.sh`)
- [ ] Aucun secret, adresse interne réelle, nom de serveur ou d'entreprise, captures comprises
