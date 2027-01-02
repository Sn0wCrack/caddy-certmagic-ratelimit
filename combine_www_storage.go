package caddy_certmagic_ratelimit

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/caddyserver/certmagic"
)

// pairStorage lets an apex domain and its www subdomain use each other's
// certificates. CertMagic stores a certificate only under the name it was
// obtained for, even if it covers the partner name too.
type pairStorage struct {
	certmagic.Storage
	keys *keyRing
}

func newPairStorage(storage certmagic.Storage, keys *keyRing) certmagic.Storage {
	s := &pairStorage{Storage: storage, keys: keys}
	if locker, ok := storage.(certmagic.TryLocker); ok {
		return &tryPairStorage{pairStorage: s, locker: locker}
	}
	return s
}

// siteKey is the storage key of one of the files of a certificate.
type siteKey struct{ issuer, name, ext string }

func parseSiteKey(key string) (siteKey, bool) {
	parts := strings.Split(key, "/")
	if len(parts) != 4 || parts[0] != "certificates" {
		return siteKey{}, false
	}
	ext := path.Ext(parts[3])
	if strings.TrimSuffix(parts[3], ext) != parts[2] || !slices.Contains([]string{".key", ".crt", ".json"}, ext) {
		return siteKey{}, false
	}
	return siteKey{parts[1], parts[2], ext}, true
}

func (k siteKey) String() string {
	return path.Join("certificates", k.issuer, k.name, k.name+k.ext)
}

func (k siteKey) with(name, ext string) string {
	return siteKey{k.issuer, name, ext}.String()
}

// resolve returns the key to read for key: the partner's if it has the newest
// complete certificate covering the requested name, otherwise key itself.
func (s *pairStorage) resolve(ctx context.Context, key string) string {
	k, ok := parseSiteKey(key)
	if !ok {
		return key
	}
	partner, ok := partnerName(k.name)
	if !ok {
		return key
	}
	theirs, ok := s.issuedAt(ctx, k, partner)
	if !ok {
		return key
	}
	if ours, ok := s.issuedAt(ctx, k, k.name); ok && !theirs.After(ours) {
		return key
	}
	return k.with(partner, k.ext)
}

// issuedAt returns when the certificate stored under name was issued, if all
// of its files exist and it covers the name of k.
func (s *pairStorage) issuedAt(ctx context.Context, k siteKey, name string) (time.Time, bool) {
	if !s.Storage.Exists(ctx, k.with(name, ".key")) || !s.Storage.Exists(ctx, k.with(name, ".json")) {
		return time.Time{}, false
	}
	data, err := s.Storage.Load(ctx, k.with(name, ".crt"))
	if err != nil {
		return time.Time{}, false
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return time.Time{}, false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.VerifyHostname(k.name) != nil {
		return time.Time{}, false
	}
	return cert.NotBefore, true
}

func (s *pairStorage) Load(ctx context.Context, key string) ([]byte, error) {
	data, err := s.Storage.Load(ctx, s.resolve(ctx, key))
	// keys which are reused on renewal are loaded instead of generated
	if err == nil && strings.HasSuffix(key, ".key") {
		if private, err := certmagic.PEMDecodePrivateKey(data); err == nil {
			s.keys.add(private)
		}
	}
	return data, err
}

func (s *pairStorage) Exists(ctx context.Context, key string) bool {
	return s.Storage.Exists(ctx, s.resolve(ctx, key))
}

func (s *pairStorage) Store(ctx context.Context, key string, value []byte) error {
	if base, ok := strings.CutSuffix(key, ".compromised"); ok {
		if err := s.deletePartnerKey(ctx, base, value); err != nil {
			return err
		}
	}
	return s.Storage.Store(ctx, s.metadataKey(key, value), value)
}

// metadataKey redirects updates to the metadata of a certificate which was
// read from the partner's key, as CertMagic writes them to the requested name.
func (s *pairStorage) metadataKey(key string, value []byte) string {
	k, ok := parseSiteKey(key)
	if !ok || k.ext != ".json" {
		return key
	}
	partner, ok := partnerName(k.name)
	if !ok {
		return key
	}
	var resource certmagic.CertificateResource
	if json.Unmarshal(value, &resource) != nil || !slices.Equal(resource.SANs, []string{partner}) {
		return key
	}
	return k.with(partner, k.ext)
}

// deletePartnerKey removes the partner's copy of a compromised private key.
// CertMagic only removes the one stored under the requested name.
func (s *pairStorage) deletePartnerKey(ctx context.Context, key string, compromised []byte) error {
	k, ok := parseSiteKey(key)
	if !ok {
		return nil
	}
	partner, ok := partnerName(k.name)
	if !ok {
		return nil
	}
	partnerKey := k.with(partner, k.ext)
	if data, err := s.Storage.Load(ctx, partnerKey); err != nil || string(data) != string(compromised) {
		return nil
	}
	return s.Storage.Delete(ctx, partnerKey)
}

// lockName makes both names of a pair share a lock, so that concurrent
// requests for them result in one certificate.
func lockName(name string) string {
	const prefix = "issue_cert_"
	if subject, ok := strings.CutPrefix(name, prefix); ok && strings.HasPrefix(subject, "www.") {
		if apex, ok := partnerName(subject); ok {
			return prefix + apex
		}
	}
	return name
}

func (s *pairStorage) Lock(ctx context.Context, name string) error {
	return s.Storage.Lock(ctx, lockName(name))
}

func (s *pairStorage) Unlock(ctx context.Context, name string) error {
	return s.Storage.Unlock(ctx, lockName(name))
}

func (s *pairStorage) RenewLockLease(ctx context.Context, name string, duration time.Duration) error {
	if renewer, ok := s.Storage.(certmagic.LockLeaseRenewer); ok {
		return renewer.RenewLockLease(ctx, lockName(name), duration)
	}
	return nil
}

type tryPairStorage struct {
	*pairStorage
	locker certmagic.TryLocker
}

func (s *tryPairStorage) TryLock(ctx context.Context, name string) (bool, error) {
	return s.locker.TryLock(ctx, lockName(name))
}

var (
	_ certmagic.Storage          = (*pairStorage)(nil)
	_ certmagic.LockLeaseRenewer = (*pairStorage)(nil)
	_ certmagic.TryLocker        = (*tryPairStorage)(nil)
)
