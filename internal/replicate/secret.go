package replicate

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/encrypt"
)

// Secret keys of S3 storage nodes are encrypted in the database with the
// installation's KMS, so a stolen database or backup does not open the
// buckets. Values stored before that have no prefix and are read as they are.
const sealedPrefix = "kms1:"

var secretKeys struct {
	sync.RWMutex
	kms    encrypt.KMSClient
	keyID  string
	opened map[string]string // sealed -> plain, so each copy does not ask the KMS
}

// SetSecretKeys sets the KMS that protects storage node secrets. Without one
// (tools, development with the mock KMS) new secrets are stored as given.
func SetSecretKeys(kms encrypt.KMSClient, keyID string) {
	secretKeys.Lock()
	defer secretKeys.Unlock()
	secretKeys.kms, secretKeys.keyID, secretKeys.opened = kms, keyID, map[string]string{}
}

// SealSecret returns what to store for a secret key.
func SealSecret(plain string) (string, error) {
	secretKeys.RLock()
	kms, keyID := secretKeys.kms, secretKeys.keyID
	secretKeys.RUnlock()
	if plain == "" || kms == nil {
		return plain, nil
	}
	sealed, err := kms.Encrypt(keyID, []byte(plain))
	if err != nil {
		return "", fmt.Errorf("encrypt the storage node secret: %w", err)
	}
	return sealedPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func openSecret(stored string) (string, error) {
	encoded, sealed := strings.CutPrefix(stored, sealedPrefix)
	if !sealed {
		return stored, nil
	}
	secretKeys.RLock()
	kms, keyID, plain := secretKeys.kms, secretKeys.keyID, secretKeys.opened[stored]
	secretKeys.RUnlock()
	if plain != "" {
		return plain, nil
	}
	if kms == nil {
		return "", errors.New("the secret is encrypted and no KMS is configured")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	out, err := kms.Decrypt(keyID, raw)
	if err != nil {
		return "", err
	}
	secretKeys.Lock()
	if len(secretKeys.opened) > 1000 {
		secretKeys.opened = map[string]string{}
	}
	secretKeys.opened[stored] = string(out)
	secretKeys.Unlock()
	return string(out), nil
}

// SealStoredSecrets encrypts secrets stored by earlier versions. It is safe
// to run on every start and on several replicas at once.
func SealStoredSecrets(ctx context.Context, db *sql.DB) error {
	ctx = database.WithSystemScope(ctx)
	rows, err := db.QueryContext(ctx, `SELECT id, s3_secret_key FROM replication_nodes
		WHERE COALESCE(s3_secret_key, '') <> '' AND s3_secret_key NOT LIKE $1`, sealedPrefix+"%")
	if err != nil {
		return err
	}
	defer rows.Close()
	plain := map[string]string{}
	for rows.Next() {
		var id, secret string
		if err := rows.Scan(&id, &secret); err != nil {
			return err
		}
		plain[id] = secret
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for id, secret := range plain {
		sealed, err := SealSecret(secret)
		if err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, `UPDATE replication_nodes SET s3_secret_key = $1 WHERE id = $2 AND s3_secret_key = $3`, sealed, id, secret); err != nil {
			return err
		}
	}
	if len(plain) > 0 {
		slog.InfoContext(ctx, "storage node secrets encrypted", "component", "replication", "count", len(plain))
	}
	return nil
}
