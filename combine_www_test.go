package caddy_certmagic_ratelimit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
	_ "github.com/caddyserver/caddy/v2/modules/filestorage"
	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
)

// testCA stands in for an ACME CA. Names in unresolvable fail their challenge,
// and names in denied are refused by the on-demand permission module.
var testCA = struct {
	sync.Mutex
	unresolvable map[string]bool
	denied       map[string]bool
	orders       []string
	lifetime     time.Duration
	key          *ecdsa.PrivateKey
}{}

func init() {
	caddy.RegisterModule(testIssuer{})
	caddy.RegisterModule(testPermission{})
}

type testIssuer struct{}

func (testIssuer) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "tls.issuance.combine_test", New: func() caddy.Module { return new(testIssuer) }}
}

func (testIssuer) IssuerKey() string { return "combine_test" }

func (testIssuer) Issue(_ context.Context, csr *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	testCA.Lock()
	defer testCA.Unlock()

	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	testCA.orders = append(testCA.orders, strings.Join(csr.DNSNames, " "))
	for _, name := range csr.DNSNames {
		if testCA.unresolvable[name] {
			return nil, fmt.Errorf("solving challenges: %w", acme.Problem{Type: acme.ProblemTypeDNS, Detail: "NXDOMAIN " + name})
		}
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial,
		DNSNames:     csr.DNSNames,
		NotBefore:    time.Now().Add(-time.Second),
		NotAfter:     time.Now().Add(testCA.lifetime),
	}, &x509.Certificate{Subject: pkix.Name{CommonName: "test CA"}}, csr.PublicKey, testCA.key)
	if err != nil {
		return nil, err
	}
	return &certmagic.IssuedCertificate{Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

type testPermission struct{}

func (testPermission) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "tls.permission.combine_test", New: func() caddy.Module { return new(testPermission) }}
}

func (testPermission) CertificateAllowed(_ context.Context, name string) error {
	testCA.Lock()
	defer testCA.Unlock()
	if testCA.denied[name] {
		return caddytls.ErrPermissionDenied
	}
	return nil
}

func resetTestCA(t *testing.T) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	testCA.Lock()
	defer testCA.Unlock()
	testCA.unresolvable = map[string]bool{}
	testCA.denied = map[string]bool{}
	testCA.orders = nil
	testCA.lifetime = time.Hour
	testCA.key = key
}

func orders() []string {
	testCA.Lock()
	defer testCA.Unlock()
	return slices.Clone(testCA.orders)
}

// startCaddy runs Caddy with a catch-all on-demand policy and returns the
// address of its HTTPS server.
func startCaddy(t *testing.T, storage string, combine bool) string {
	t.Helper()

	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()

	app := ""
	if combine {
		app = `"certmagic_combine_www": {},`
	}
	config := fmt.Sprintf(`{
		"admin": {"disabled": true, "config": {"persist": false}},
		"storage": {"module": "file_system", "root": %q},
		"apps": {
			%s
			"http": {
				"https_port": %d,
				"servers": {"test": {
					"listen": [%q],
					"protocols": ["h1"],
					"tls_connection_policies": [{}],
					"automatic_https": {"disable_redirects": true}
				}}
			},
			"tls": {"automation": {
				"policies": [{"on_demand": true, "reuse_private_keys": true, "issuers": [{"module": "combine_test"}]}],
				"on_demand": {"permission": {"module": "combine_test"}}
			}}
		}
	}`, storage, app, port, addr)

	if err := caddy.Load([]byte(config), true); err != nil {
		t.Fatalf("loading config: %v", err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })

	return addr
}

func handshake(t *testing.T, addr, name string) *x509.Certificate {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: name, InsecureSkipVerify: true})
	if err != nil {
		t.Errorf("handshake for %s: %v", name, err)
		return &x509.Certificate{SerialNumber: new(big.Int)}
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0]
}

func assertNames(t *testing.T, cert *x509.Certificate, names ...string) {
	t.Helper()
	got := slices.Clone(cert.DNSNames)
	slices.Sort(got)
	slices.Sort(names)
	if !slices.Equal(got, names) {
		t.Errorf("certificate names = %v, want %v", got, names)
	}
}

func assertOrders(t *testing.T, want ...string) {
	t.Helper()
	if got := orders(); !slices.Equal(got, want) {
		t.Errorf("orders = %q, want %q", got, want)
	}
}

func TestCombineWWWSharesOneCertificate(t *testing.T) {
	for _, first := range []string{"shared-one.com", "www.shared-two.com"} {
		t.Run(first, func(t *testing.T) {
			resetTestCA(t)
			storage := t.TempDir()
			apex := strings.TrimPrefix(first, "www.")
			www := "www." + apex
			second := apex
			if first == apex {
				second = www
			}

			addr := startCaddy(t, storage, true)
			cert := handshake(t, addr, first)
			assertNames(t, cert, apex, www)
			if got := handshake(t, addr, second); got.SerialNumber.Cmp(cert.SerialNumber) != 0 {
				t.Errorf("%s was served a different certificate", second)
			}

			// with an empty cache, both names load it from storage
			if err := caddy.Stop(); err != nil {
				t.Fatal(err)
			}
			addr = startCaddy(t, storage, true)
			for _, name := range []string{second, first} {
				if got := handshake(t, addr, name); got.SerialNumber.Cmp(cert.SerialNumber) != 0 {
					t.Errorf("%s was served a different certificate after restart", name)
				}
			}
			assertOrders(t, apex+" "+www)
		})
	}
}

func TestCombineWWWConcurrentRequests(t *testing.T) {
	resetTestCA(t)
	addr := startCaddy(t, t.TempDir(), true)

	var wg sync.WaitGroup
	for _, name := range []string{"concurrent.com", "www.concurrent.com"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assertNames(t, handshake(t, addr, name), "concurrent.com", "www.concurrent.com")
		}()
	}
	wg.Wait()

	assertOrders(t, "concurrent.com www.concurrent.com")
}

func TestCombineWWWFallsBackToRequestedName(t *testing.T) {
	resetTestCA(t)
	testCA.unresolvable["www.apex-only.com"] = true
	addr := startCaddy(t, t.TempDir(), true)

	assertNames(t, handshake(t, addr, "apex-only.com"), "apex-only.com")
	assertOrders(t, "apex-only.com www.apex-only.com", "apex-only.com")
}

func TestCombineWWWDoesNotRequestDeniedPartner(t *testing.T) {
	resetTestCA(t)
	testCA.denied["denied.com"] = true
	addr := startCaddy(t, t.TempDir(), true)

	assertNames(t, handshake(t, addr, "www.denied.com"), "www.denied.com")
	assertOrders(t, "www.denied.com")
}

func TestCombineWWWIgnoresOtherSubdomains(t *testing.T) {
	resetTestCA(t)
	addr := startCaddy(t, t.TempDir(), true)

	assertNames(t, handshake(t, addr, "api.subdomain.com"), "api.subdomain.com")
	assertOrders(t, "api.subdomain.com")
}

func TestCombineWWWDisabledByDefault(t *testing.T) {
	resetTestCA(t)
	addr := startCaddy(t, t.TempDir(), false)

	assertNames(t, handshake(t, addr, "disabled.com"), "disabled.com")
	assertNames(t, handshake(t, addr, "www.disabled.com"), "www.disabled.com")
}

// The apex stops resolving after a combined certificate was issued, and is
// never requested again. The www name must move to its own certificate.
func TestCombineWWWRenewalAfterPartnerStopsResolving(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for a certificate to expire")
	}
	resetTestCA(t)
	testCA.lifetime = 9 * time.Second
	addr := startCaddy(t, t.TempDir(), true)

	// first requested by the apex, so the certificate is stored under it
	combined := handshake(t, addr, "moved.com")
	assertNames(t, combined, "moved.com", "www.moved.com")

	testCA.Lock()
	testCA.unresolvable["moved.com"] = true
	testCA.lifetime = time.Hour
	testCA.Unlock()

	for time.Now().Before(combined.NotAfter.Add(2 * time.Second)) {
		handshake(t, addr, "www.moved.com")
		time.Sleep(250 * time.Millisecond)
	}

	cert := handshake(t, addr, "www.moved.com")
	assertNames(t, cert, "www.moved.com")
	if time.Now().After(cert.NotAfter) {
		t.Errorf("served a certificate which expired at %s", cert.NotAfter)
	}
}

func TestPartnerName(t *testing.T) {
	for name, want := range map[string]string{
		"example.com":         "www.example.com",
		"www.example.com":     "example.com",
		"example.co.uk":       "www.example.co.uk",
		"www.example.co.uk":   "example.co.uk",
		"api.example.com":     "",
		"www.api.example.com": "",
		"co.uk":               "",
		"localhost":           "",
		"192.0.2.1":           "",
		"*.example.com":       "",
	} {
		got, ok := partnerName(name)
		if got != want || ok != (want != "") {
			t.Errorf("partnerName(%q) = %q, %t; want %q", name, got, ok, want)
		}
	}
}

func TestPairStorageWritesReachTheSharedCertificate(t *testing.T) {
	ctx := context.Background()
	inner := &certmagic.FileStorage{Path: t.TempDir()}
	storage := newPairStorage(inner, nil)
	key := func(name, ext string) string { return siteKey{"ca", name, ext}.String() }

	// ACME Renewal Information for a certificate read through the partner
	metadata, err := json.Marshal(certmagic.CertificateResource{SANs: []string{"www.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.Store(ctx, key("example.com", ".json"), metadata); err != nil {
		t.Fatal(err)
	}
	if !inner.Exists(ctx, key("www.example.com", ".json")) || inner.Exists(ctx, key("example.com", ".json")) {
		t.Error("metadata was not written to the partner")
	}

	// a compromised key must not survive in the partner
	if err := inner.Store(ctx, key("www.example.com", ".key"), []byte("compromised")); err != nil {
		t.Fatal(err)
	}
	if err := storage.Store(ctx, key("example.com", ".key")+".compromised", []byte("compromised")); err != nil {
		t.Fatal(err)
	}
	if _, err := inner.Load(ctx, key("www.example.com", ".key")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("partner key was not removed: %v", err)
	}
}

func TestParseCombineWWWOption(t *testing.T) {
	adapter := caddyconfig.GetAdapter("caddyfile")

	out, _, err := adapter.Adapt([]byte("{\n certmagic_combine_www\n}\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"certmagic_combine_www":{}`) {
		t.Errorf("app is missing from %s", out)
	}

	if _, err := parseCombineWWWOption(caddyfile.NewTestDispenser("certmagic_combine_www on"), nil); err == nil {
		t.Error("expected an error for an argument")
	}
}
