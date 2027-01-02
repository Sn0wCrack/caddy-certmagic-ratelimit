package caddy_certmagic_ratelimit

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
	"go.uber.org/zap"
	"golang.org/x/net/publicsuffix"
)

func init() {
	caddy.RegisterModule(CombineWWW{})
}

// CombineWWW is a Caddy app which makes on-demand TLS obtain a single
// certificate covering both an apex domain and its www subdomain. If that
// certificate cannot be obtained, one for only the requested name is obtained
// instead. The feature is enabled by the presence of the app in the config.
//
// It works through CertMagic's extension points, so CertMagic still does the
// locking, storing, loading and renewing.
type CombineWWW struct {
	logger   *zap.Logger
	policies []*caddytls.AutomationPolicy
	keys     *keyRing
}

func (CombineWWW) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "certmagic_combine_www",
		New: func() caddy.Module { return new(CombineWWW) },
	}
}

// Provision hooks into the CertMagic config of every on-demand automation policy.
func (c *CombineWWW) Provision(ctx caddy.Context) error {
	c.logger = ctx.Logger()
	c.keys = &keyRing{signers: make(map[string]crypto.Signer)}

	// the HTTP app rebuilds and adds automation policies while it is being
	// provisioned, so it has to be done before we modify them
	if _, err := ctx.AppIfConfigured("http"); err != nil && !errors.Is(err, caddy.ErrNotConfigured) {
		return fmt.Errorf("getting http app: %w", err)
	}
	app, err := ctx.App("tls")
	if err != nil {
		return fmt.Errorf("getting tls app: %w", err)
	}
	tlsApp := app.(*caddytls.TLS)
	if tlsApp.Automation == nil {
		return nil
	}
	c.policies = tlsApp.Automation.Policies

	hooked := 0
	for _, ap := range c.policies {
		if !ap.OnDemand {
			continue
		}
		cfg, err := certMagicConfig(ctx, tlsApp, ap)
		if err != nil {
			c.logger.Warn("cannot combine apex and www certificates for automation policy",
				zap.Strings("subjects", ap.Subjects()), zap.Error(err))
			continue
		}
		c.hook(cfg)
		hooked++
	}

	if hooked == 0 {
		c.logger.Warn("no certificates will be combined because on-demand TLS is not enabled")
	}

	return nil
}

func (c *CombineWWW) Start() error { return nil }

func (c *CombineWWW) Stop() error { return nil }

// certMagicConfig returns the CertMagic config of ap. Caddy only exposes it to
// issuers, so the policy is rebuilt with an issuer that captures it.
func certMagicConfig(ctx caddy.Context, tlsApp *caddytls.TLS, ap *caddytls.AutomationPolicy) (*certmagic.Config, error) {
	original := ap.Issuers
	issuers := original
	if len(issuers) == 0 {
		var err error
		issuers, err = caddytls.DefaultIssuersProvisioned(ctx)
		if err != nil {
			return nil, err
		}
	}

	probe := new(configProbe)
	ap.Issuers = []certmagic.Issuer{probe}
	err := ap.RebuildCertMagic(tlsApp)
	ap.Issuers = original
	if err != nil {
		return nil, err
	}

	probe.cfg.Issuers = issuers
	for _, issuer := range issuers {
		if setter, ok := issuer.(caddytls.ConfigSetter); ok {
			setter.SetConfig(probe.cfg)
		}
	}

	return probe.cfg, nil
}

type configProbe struct{ cfg *certmagic.Config }

func (p *configProbe) SetConfig(cfg *certmagic.Config) { p.cfg = cfg }

func (*configProbe) IssuerKey() string { return "config_probe" }

func (*configProbe) Issue(context.Context, *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	return nil, errors.New("config probe cannot issue certificates")
}

func (c *CombineWWW) hook(cfg *certmagic.Config) {
	issuers := make([]certmagic.Issuer, len(cfg.Issuers))
	for i, issuer := range cfg.Issuers {
		issuers[i] = c.wrapIssuer(cfg, issuer)
	}
	cfg.Issuers = issuers
	cfg.KeySource = recordingKeySource{cfg.KeySource, c.keys}
	cfg.Storage = newPairStorage(cfg.Storage, c.keys)

	next := cfg.OnEvent
	cfg.OnEvent = func(ctx context.Context, event string, data map[string]any) error {
		var err error
		if next != nil {
			err = next(ctx, event, data)
		}
		if name, ok := data["identifier"].(string); ok && event == "cert_obtained" {
			c.cacheReplacement(ctx, cfg, name)
		}
		return err
	}
}

// cacheReplacement loads the new certificate for name into the cache if a
// combined certificate is cached for it. CertMagic only reloads a certificate
// by its first name, so if that name has stopped resolving, the other name
// would otherwise keep being served the combined certificate after it expires.
func (c *CombineWWW) cacheReplacement(ctx context.Context, cfg *certmagic.Config, name string) {
	partner, ok := partnerName(name)
	if !ok {
		return
	}
	for _, cert := range caddytls.AllMatchingCertificates(name) {
		if slices.Contains(cert.Names, partner) {
			if _, err := cfg.CacheManagedCertificate(ctx, name); err != nil {
				c.logger.Error("caching new certificate", zap.String("identifier", name), zap.Error(err))
			}
			return
		}
	}
}

// partnerName returns the www subdomain of an apex domain, or the apex domain
// of a www subdomain. Other names have no partner.
func partnerName(name string) (string, bool) {
	if !certmagic.SubjectQualifiesForPublicCert(name) || strings.Contains(name, "*") || net.ParseIP(name) != nil {
		return "", false
	}
	apex, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return "", false
	}
	switch name {
	case apex:
		return "www." + apex, true
	case "www." + apex:
		return apex, true
	}
	return "", false
}

// policyFor returns the index of the automation policy that applies to name,
// or -1 if none of them matches it.
func (c *CombineWWW) policyFor(name string) int {
	return slices.IndexFunc(c.policies, func(ap *caddytls.AutomationPolicy) bool {
		return len(ap.Subjects()) == 0 || slices.ContainsFunc(ap.Subjects(), func(subject string) bool {
			return certmagic.MatchWildcard(name, subject)
		})
	})
}

// combinedCSR returns a copy of csr which also requests the partner of its
// name, or nil if the certificate must not be combined.
func (c *CombineWWW) combinedCSR(ctx context.Context, cfg *certmagic.Config, csr *x509.CertificateRequest) (*x509.CertificateRequest, error) {
	names := slices.Clone(csr.DNSNames)
	if cn := csr.Subject.CommonName; cn != "" && !slices.Contains(names, cn) {
		names = append(names, cn)
	}
	if len(names) != 1 || len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) > 0 {
		return nil, nil
	}
	name := names[0]
	partner, ok := partnerName(name)
	if !ok || c.policyFor(name) != c.policyFor(partner) || cfg.OnDemand == nil {
		return nil, nil
	}
	if cfg.OnDemand.DecisionFunc != nil {
		if err := cfg.OnDemand.DecisionFunc(ctx, partner); err != nil {
			c.logger.Debug("partner name is not allowed a certificate",
				zap.String("identifier", name), zap.String("partner", partner), zap.Error(err))
			return nil, nil
		}
	}
	signer, ok := c.keys.get(csr.RawSubjectPublicKeyInfo)
	if !ok {
		return nil, fmt.Errorf("private key for %s is not available", name)
	}

	template := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: csr.Subject.CommonName},
		DNSNames: []string{name, partner},
	}
	slices.SortFunc(template.DNSNames, func(a, b string) int { return len(a) - len(b) })
	if template.Subject.CommonName != "" {
		template.DNSNames = slices.DeleteFunc(template.DNSNames, func(n string) bool {
			return n == template.Subject.CommonName
		})
	}
	subjectAltName := asn1.ObjectIdentifier{2, 5, 29, 17}
	for _, ext := range csr.Extensions {
		if !ext.Id.Equal(subjectAltName) {
			template.ExtraExtensions = append(template.ExtraExtensions, ext)
		}
	}

	der, err := x509.CreateCertificateRequest(rand.Reader, template, signer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificateRequest(der)
}

// wrapIssuer returns an issuer which tries to obtain a combined certificate.
func (c *CombineWWW) wrapIssuer(cfg *certmagic.Config, issuer certmagic.Issuer) certmagic.Issuer {
	// Caddy identifies this issuer by its type to answer HTTP validation
	if _, ok := issuer.(*caddytls.ZeroSSLIssuer); ok {
		c.logger.Warn("certificates from the zerossl issuer module are not combined")
		return issuer
	}
	wrapped := &pairIssuer{Issuer: issuer, app: c, cfg: cfg}
	if acme, ok := issuer.(acmeIssuer); ok {
		return &acmePairIssuer{pairIssuer: wrapped, acme: acme}
	}
	return wrapped
}

type pairIssuer struct {
	certmagic.Issuer
	app *CombineWWW
	cfg *certmagic.Config
}

// Issue tries to obtain a combined certificate, and obtains the requested one
// if that fails for any reason, so combining never prevents issuance.
func (i *pairIssuer) Issue(ctx context.Context, csr *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	combined, err := i.app.combinedCSR(ctx, i.cfg, csr)
	if err != nil {
		i.app.logger.Error("preparing combined certificate request", zap.Strings("identifiers", csr.DNSNames), zap.Error(err))
	}
	if combined != nil {
		cert, err := i.Issuer.Issue(ctx, combined)
		if err == nil || ctx.Err() != nil {
			return cert, err
		}
		i.app.logger.Warn("could not obtain combined certificate; obtaining only the requested name",
			zap.Strings("combined_identifiers", combined.DNSNames),
			zap.Strings("identifiers", csr.DNSNames),
			zap.Error(err))
	}
	return i.Issuer.Issue(ctx, csr)
}

func (i *pairIssuer) PreCheck(ctx context.Context, names []string, interactive bool) error {
	if checker, ok := i.Issuer.(certmagic.PreChecker); ok {
		return checker.PreCheck(ctx, names, interactive)
	}
	return nil
}

func (i *pairIssuer) Revoke(ctx context.Context, cert certmagic.CertificateResource, reason int) error {
	if revoker, ok := i.Issuer.(certmagic.Revoker); ok {
		return revoker.Revoke(ctx, cert, reason)
	}
	return fmt.Errorf("issuer %s does not support revocation", i.IssuerKey())
}

// acmeIssuer is implemented by Caddy's ACME issuer. The HTTP challenge handler
// and ACME Renewal Information depend on these methods.
type acmeIssuer interface {
	GetACMEIssuer() *caddytls.ACMEIssuer
	certmagic.RenewalInfoGetter
}

type acmePairIssuer struct {
	*pairIssuer
	acme acmeIssuer
}

func (i *acmePairIssuer) GetACMEIssuer() *caddytls.ACMEIssuer { return i.acme.GetACMEIssuer() }

func (i *acmePairIssuer) GetRenewalInfo(ctx context.Context, cert certmagic.Certificate) (acme.RenewalInfo, error) {
	return i.acme.GetRenewalInfo(ctx, cert)
}

// keyRing remembers recently used private keys, which are needed to sign the
// combined certificate request since issuers are only given the original one.
type keyRing struct {
	mu      sync.Mutex
	signers map[string]crypto.Signer
}

const maxKeys = 4096

func (r *keyRing) add(key crypto.PrivateKey) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return
	}
	public, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.signers) >= maxKeys {
		for k := range r.signers {
			delete(r.signers, k)
			break
		}
	}
	r.signers[string(public)] = signer
}

func (r *keyRing) get(public []byte) (crypto.Signer, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	signer, ok := r.signers[string(public)]
	return signer, ok
}

type recordingKeySource struct {
	source certmagic.KeyGenerator
	keys   *keyRing
}

func (s recordingKeySource) GenerateKey() (crypto.PrivateKey, error) {
	key, err := s.source.GenerateKey()
	if err == nil {
		s.keys.add(key)
	}
	return key, err
}

var (
	_ acmeIssuer = (*caddytls.ACMEIssuer)(nil)

	_ caddy.App         = (*CombineWWW)(nil)
	_ caddy.Provisioner = (*CombineWWW)(nil)

	_ certmagic.Issuer            = (*pairIssuer)(nil)
	_ certmagic.PreChecker        = (*pairIssuer)(nil)
	_ certmagic.Revoker           = (*pairIssuer)(nil)
	_ certmagic.RenewalInfoGetter = (*acmePairIssuer)(nil)
)
