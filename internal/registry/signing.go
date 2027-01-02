package registry

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/securestor/securestor/internal/models"
)

// Package managers of Linux distributions trust a repository by an OpenPGP key that signs its
// index, and Terraform checks the signature of a provider's checksums. Each repository has a key of its own, made when it is first needed.

// SigningKeyStore keeps the signing keys of repositories, as sealed by the Service.
type SigningKeyStore interface {
	// SigningKey returns ErrNotFound for a repository without a key.
	SigningKey(ctx context.Context, repo *models.Repository) ([]byte, error)
	// AddSigningKey stores a key unless the repository has one, for example from another
	// replica a moment ago.
	AddSigningKey(ctx context.Context, repo *models.Repository, key []byte) error
}

// SQLSigningKeys is the production SigningKeyStore.
type SQLSigningKeys struct{ DB *sql.DB }

// SigningKey implements SigningKeyStore.
func (s SQLSigningKeys) SigningKey(ctx context.Context, repo *models.Repository) ([]byte, error) {
	var key []byte
	err := s.DB.QueryRowContext(ctx, `SELECT private_key FROM repository_signing_keys
		WHERE repository_id = $1 AND tenant_id = $2`, repo.ID, repo.TenantID).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return key, err
}

// AddSigningKey implements SigningKeyStore.
func (s SQLSigningKeys) AddSigningKey(ctx context.Context, repo *models.Repository, key []byte) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO repository_signing_keys (repository_id, tenant_id, private_key)
		VALUES ($1, $2, $3) ON CONFLICT (repository_id) DO NOTHING`, repo.ID, repo.TenantID, key)
	return err
}

// signingKey returns the repository's key, which it makes if there is none.
func (s *Service) signingKey(ctx context.Context, repo *models.Repository) (*openpgp.Entity, error) {
	if e, ok := s.signers.Load(repo.ID); ok {
		return e.(*openpgp.Entity), nil
	}
	if s.SigningKeys == nil {
		return nil, errors.New("no store for signing keys")
	}
	stored, err := s.SigningKeys.SigningKey(ctx, repo)
	if errors.Is(err, ErrNotFound) {
		var sealed []byte
		if sealed, err = s.newSigningKey(ctx, repo); err != nil {
			return nil, err
		}
		if err = s.SigningKeys.AddSigningKey(ctx, repo, sealed); err != nil {
			return nil, fmt.Errorf("store the signing key: %w", err)
		}
		stored, err = s.SigningKeys.SigningKey(ctx, repo) // the one that was first
	}
	if err != nil {
		return nil, fmt.Errorf("read the signing key: %w", err)
	}
	blob, err := s.unsealBlob(ctx, repo.TenantID, memoryBlob{bytes.NewReader(stored)})
	if err != nil {
		return nil, fmt.Errorf("open the signing key: %w", err)
	}
	e, err := openpgp.ReadEntity(packet.NewReader(blob.Reader()))
	if err != nil {
		return nil, fmt.Errorf("parse the signing key: %w", err)
	}
	s.signers.Store(repo.ID, e)
	return e, nil
}

func (s *Service) newSigningKey(ctx context.Context, repo *models.Repository) ([]byte, error) {
	name := repo.Name
	if strings.ContainsAny(name, "()<>\x00") { // not allowed in a user ID
		name = repo.ID.String()
	}
	// Made an hour ago for clients whose clock is behind
	e, err := openpgp.NewEntity("SecureStor repository "+name, "", "", keyFor(repo.Type))
	if err != nil {
		return nil, fmt.Errorf("make a signing key: %w", err)
	}
	e.Subkeys = nil // for encryption, which this key is not for
	var plain bytes.Buffer
	if err := e.SerializePrivateWithoutSigning(&plain, nil); err != nil {
		return nil, fmt.Errorf("make a signing key: %w", err)
	}
	if s.Sealer == nil {
		return plain.Bytes(), nil
	}
	sealed, err := s.Sealer.SealStream(ctx, repo.TenantID, &plain)
	if err != nil {
		return nil, fmt.Errorf("encrypt the signing key: %w", err)
	}
	return io.ReadAll(sealed)
}

type memoryBlob struct{ *bytes.Reader }

func (memoryBlob) Close() error { return nil }

func publicKey(e *openpgp.Entity) ([]byte, error) {
	var b bytes.Buffer
	w, err := armor.Encode(&b, openpgp.PublicKeyType, nil)
	if err != nil {
		return nil, err
	}
	if err := e.Serialize(w); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	b.WriteByte('\n')
	return b.Bytes(), nil
}

func keyFor(repositoryType string) *packet.Config {
	c := signingAt(time.Now().Add(-time.Hour))
	if repositoryType == rpmFormat || repositoryType == tfFormat { // Red Hat's systems in FIPS mode and older Terraform versions refuse Ed25519
		c.Algorithm, c.RSABits = packet.PubKeyAlgoRSA, 3072
	}
	return c
}

func signingAt(now time.Time) *packet.Config {
	return &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, Time: func() time.Time { return now }}
}

// signInline returns text with a signature around it.
func signInline(e *openpgp.Entity, text []byte, now time.Time) ([]byte, error) {
	var b bytes.Buffer
	w, err := clearsign.Encode(&b, e.PrivateKey, signingAt(now))
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(text); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	b.WriteByte('\n')
	return b.Bytes(), nil
}

// signDetached returns the signature of data.
func signDetached(e *openpgp.Entity, data []byte, now time.Time) ([]byte, error) {
	var b bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&b, e, bytes.NewReader(data), signingAt(now)); err != nil {
		return nil, err
	}
	b.WriteByte('\n')
	return b.Bytes(), nil
}
