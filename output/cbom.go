package output

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/olelbis/tlsanalyzer/scan"
	"github.com/olelbis/tlsanalyzer/tlsprobe"
)

// CBOMSpecVersion is the CycloneDX specification version the CBOM export
// follows. CycloneDX 1.6 is the first release with cryptographic assets.
const CBOMSpecVersion = "1.6"

const cbomSchemaURL = "http://cyclonedx.org/schema/bom-1.6.schema.json"

// cbomDocument is a CycloneDX 1.6 BOM that holds cryptographic assets only.
type cbomDocument struct {
	Schema       string           `json:"$schema"`
	BOMFormat    string           `json:"bomFormat"`
	SpecVersion  string           `json:"specVersion"`
	SerialNumber string           `json:"serialNumber"`
	Version      int              `json:"version"`
	Metadata     cbomMetadata     `json:"metadata"`
	Components   []cbomComponent  `json:"components,omitempty"`
	Dependencies []cbomDependency `json:"dependencies,omitempty"`
}

type cbomMetadata struct {
	Timestamp string    `json:"timestamp"`
	Tools     cbomTools `json:"tools"`
}

type cbomTools struct {
	Components []cbomToolComponent `json:"components"`
}

type cbomToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type cbomComponent struct {
	Type             string         `json:"type"`
	BOMRef           string         `json:"bom-ref"`
	Name             string         `json:"name"`
	CryptoProperties cbomCrypto     `json:"cryptoProperties"`
	Properties       []cbomProperty `json:"properties,omitempty"`
}

type cbomProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cbomCrypto struct {
	AssetType                       string               `json:"assetType"`
	AlgorithmProperties             *cbomAlgorithm       `json:"algorithmProperties,omitempty"`
	CertificateProperties           *cbomCertificate     `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterialProperties *cbomRelatedMaterial `json:"relatedCryptoMaterialProperties,omitempty"`
	ProtocolProperties              *cbomProtocol        `json:"protocolProperties,omitempty"`
}

type cbomAlgorithm struct {
	Primitive                string `json:"primitive"`
	ParameterSetIdentifier   string `json:"parameterSetIdentifier,omitempty"`
	Curve                    string `json:"curve,omitempty"`
	Mode                     string `json:"mode,omitempty"`
	ClassicalSecurityLevel   *int   `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

type cbomCertificate struct {
	SubjectName           string `json:"subjectName,omitempty"`
	IssuerName            string `json:"issuerName,omitempty"`
	NotValidBefore        string `json:"notValidBefore,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat     string `json:"certificateFormat,omitempty"`
}

type cbomRelatedMaterial struct {
	Type         string `json:"type"`
	Size         int    `json:"size,omitempty"`
	AlgorithmRef string `json:"algorithmRef,omitempty"`
}

type cbomProtocol struct {
	Type         string            `json:"type"`
	Version      string            `json:"version,omitempty"`
	CipherSuites []cbomCipherSuite `json:"cipherSuites,omitempty"`
}

type cbomCipherSuite struct {
	Name        string   `json:"name"`
	Algorithms  []string `json:"algorithms,omitempty"`
	Identifiers []string `json:"identifiers,omitempty"`
}

type cbomDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// WriteCBOMReportToFile writes a CycloneDX 1.6 cryptographic bill of
// materials for one target. The file name gets the .cdx.json suffix unless it
// already ends in .json.
func WriteCBOMReportToFile(host, port, serverName, scannerVersion string, results []scan.TLSScanResult, outputPath string, generatedAt time.Time) error {
	report, err := BuildCBOMReport(host, port, serverName, scannerVersion, results, generatedAt)
	if err != nil {
		return err
	}
	return writeCBOMFile(report, outputPath)
}

// WriteCBOMBatchReportToFile writes one CycloneDX 1.6 CBOM for every target of
// a batch run.
func WriteCBOMBatchReportToFile(reports []TargetReport, outputPath string, generatedAt time.Time) error {
	report, err := BuildCBOMBatchReport(reports, generatedAt)
	if err != nil {
		return err
	}
	return writeCBOMFile(report, outputPath)
}

func writeCBOMFile(report []byte, outputPath string) error {
	return os.WriteFile(CBOMFilePath(outputPath), report, 0640)
}

// CBOMFilePath returns the file a CBOM written for outputPath ends up in: the
// path itself when it ends in .json, otherwise with the .cdx.json suffix.
func CBOMFilePath(outputPath string) string {
	if strings.HasSuffix(outputPath, ".json") {
		return outputPath
	}
	return outputPath + ".cdx.json"
}

// BuildCBOMReport builds the CycloneDX 1.6 CBOM of one target.
func BuildCBOMReport(host, port, serverName, scannerVersion string, results []scan.TLSScanResult, generatedAt time.Time) ([]byte, error) {
	return BuildCBOMBatchReport([]TargetReport{{
		Host:           host,
		Port:           port,
		ServerName:     serverName,
		ScannerVersion: scannerVersion,
		Results:        results,
	}}, generatedAt)
}

// BuildCBOMBatchReport builds one CycloneDX 1.6 CBOM for several targets.
// Algorithms and certificates that several targets share appear once.
//
// The BOM inventories what the scan observed: the TLS protocol versions each
// endpoint accepts with their cipher suites, the algorithms behind those
// suites and behind the key exchange groups, and the certificate chain with
// its public keys and signature algorithms. It carries no policy verdict
// beyond a property naming the policy and its outcome.
func BuildCBOMBatchReport(reports []TargetReport, generatedAt time.Time) ([]byte, error) {
	b := newCBOMBuilder()
	scannerVersion := ""
	var targets []string
	for _, report := range reports {
		if scannerVersion == "" {
			scannerVersion = report.ScannerVersion
		}
		targets = append(targets, targetLabel(report.Host, report.Port, report.ServerName))
		b.addTarget(report)
	}
	timestamp := generatedAt.UTC().Format(time.RFC3339)
	doc := cbomDocument{
		Schema:       cbomSchemaURL,
		BOMFormat:    "CycloneDX",
		SpecVersion:  CBOMSpecVersion,
		SerialNumber: cbomSerialNumber(timestamp, targets),
		Version:      1,
		Metadata: cbomMetadata{
			Timestamp: timestamp,
			Tools: cbomTools{Components: []cbomToolComponent{{
				Type:    "application",
				Name:    "tlsanalyzer",
				Version: scannerVersion,
			}}},
		},
		Components:   b.components,
		Dependencies: b.dependencies(),
	}
	return json.MarshalIndent(doc, "", "  ")
}

// cbomSerialNumber derives a urn:uuid from the run time and the targets, so
// the same scan always serializes the same way.
func cbomSerialNumber(timestamp string, targets []string) string {
	sum := sha256.Sum256([]byte(timestamp + "\x00" + strings.Join(targets, "\x00")))
	id := sum[:16]
	id[6] = (id[6] & 0x0f) | 0x50 // version 5 style, name based
	id[8] = (id[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16])
}

type cbomBuilder struct {
	components []cbomComponent
	seen       map[string]bool
	deps       map[string][]string
	depOrder   []string
}

func newCBOMBuilder() *cbomBuilder {
	return &cbomBuilder{seen: map[string]bool{}, deps: map[string][]string{}}
}

// add appends a component once; a second add with the same bom-ref is a no-op.
func (b *cbomBuilder) add(c cbomComponent) {
	if b.seen[c.BOMRef] {
		return
	}
	b.seen[c.BOMRef] = true
	c.Type = "cryptographic-asset"
	b.components = append(b.components, c)
}

func (b *cbomBuilder) dependsOn(ref string, targets ...string) {
	if _, ok := b.deps[ref]; !ok {
		b.depOrder = append(b.depOrder, ref)
		b.deps[ref] = nil
	}
	for _, target := range targets {
		if target == "" || target == ref || containsString(b.deps[ref], target) {
			continue
		}
		b.deps[ref] = append(b.deps[ref], target)
	}
}

func (b *cbomBuilder) dependencies() []cbomDependency {
	out := make([]cbomDependency, 0, len(b.depOrder))
	for _, ref := range b.depOrder {
		out = append(out, cbomDependency{Ref: ref, DependsOn: b.deps[ref]})
	}
	return out
}

func containsString(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

// algSpec describes one algorithm component.
type algSpec struct {
	name      string
	primitive string
	mode      string
	paramSet  string
	curve     string
	classical int
	quantum   int
}

func (s algSpec) ref() string {
	slug := cbomSlug(s.name)
	for _, extra := range []string{s.paramSet, s.curve} {
		if part := cbomSlug(extra); part != "" && !strings.Contains(slug, part) {
			slug += "-" + part
		}
	}
	return "crypto/algorithm/" + s.primitive + "/" + slug
}

func cbomSlug(value string) string {
	var out strings.Builder
	lastDash := true
	for _, r := range strings.ToLower(value) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			out.WriteRune(r)
			lastDash = false
		case r == '.' || r == '+':
			out.WriteRune(r)
			lastDash = false
		default:
			if !lastDash {
				out.WriteByte('-')
				lastDash = true
			}
		}
	}
	return strings.Trim(out.String(), "-")
}

func (b *cbomBuilder) addAlgorithm(s algSpec) string {
	props := &cbomAlgorithm{Primitive: s.primitive, Mode: s.mode, ParameterSetIdentifier: s.paramSet, Curve: s.curve}
	if s.classical > 0 {
		level := s.classical
		props.ClassicalSecurityLevel = &level
	}
	if s.quantum > 0 {
		level := s.quantum
		props.NISTQuantumSecurityLevel = &level
	}
	b.add(cbomComponent{
		BOMRef:           s.ref(),
		Name:             s.name,
		CryptoProperties: cbomCrypto{AssetType: "algorithm", AlgorithmProperties: props},
	})
	return s.ref()
}

func (b *cbomBuilder) addTarget(report TargetReport) {
	label := targetLabel(report.Host, report.Port, report.ServerName)
	var targetProps []cbomProperty
	targetProps = append(targetProps, cbomProperty{Name: "tlsanalyzer:target", Value: label})
	if report.StartTLS != "" {
		targetProps = append(targetProps, cbomProperty{Name: "tlsanalyzer:starttls", Value: report.StartTLS})
	}
	if report.Policy != nil && report.Policy.Enabled {
		outcome := "fail"
		if report.Policy.Passed {
			outcome = "pass"
		}
		targetProps = append(targetProps, cbomProperty{Name: "tlsanalyzer:policy", Value: report.Policy.Name + ":" + outcome})
	}

	for _, result := range report.Results {
		if !result.Supported {
			continue
		}
		// Each version is linked to the certificate it served: a server can
		// present an ECDSA certificate to one handshake and an RSA one to
		// another.
		certRefs := b.addCertificates(result)
		leaf := ""
		if len(certRefs) > 0 {
			leaf = certRefs[0]
		}
		b.addProtocol(label, targetProps, result, leaf)
	}
}

func (b *cbomBuilder) addProtocol(label string, targetProps []cbomProperty, result scan.TLSScanResult, leafCert string) {
	version := strings.TrimPrefix(result.Version, "TLS ")
	ref := "crypto/protocol/tls@" + version + "#" + label
	var algRefs []string
	var suites []cbomCipherSuite

	names := result.CipherSuites
	if len(names) == 0 && result.NegotiatedCipherSuite != "" {
		names = []string{result.NegotiatedCipherSuite}
	}
	for _, name := range names {
		var refs []string
		for _, spec := range suiteAlgorithms(name) {
			refs = append(refs, b.addAlgorithm(spec))
		}
		algRefs = append(algRefs, refs...)
		suites = append(suites, cbomCipherSuite{Name: name, Algorithms: refs, Identifiers: suiteIdentifiers(name)})
	}

	for _, group := range result.KeyExchangeGroups {
		algRefs = append(algRefs, b.addAlgorithm(groupAlgorithm(group.Name, group.PostQuantum)))
	}
	if len(result.KeyExchangeGroups) == 0 && result.KeyExchangeGroup != "" {
		algRefs = append(algRefs, b.addAlgorithm(groupAlgorithm(result.KeyExchangeGroup, strings.Contains(strings.ToUpper(result.KeyExchangeGroup), "MLKEM"))))
	}
	for _, scheme := range result.KeyExchangeSignatures {
		algRefs = append(algRefs, b.addAlgorithm(algSpec{name: scheme, primitive: "signature"}))
	}
	if result.DHParameters != nil && result.DHParameters.Bits > 0 {
		bits := fmt.Sprint(result.DHParameters.Bits)
		name := "DH-" + bits
		if result.DHParameters.Group != "" {
			name = result.DHParameters.Group // a shared standard group is one asset
		}
		algRefs = append(algRefs, b.addAlgorithm(algSpec{name: name, primitive: "key-agree", paramSet: bits}))
	}

	props := append([]cbomProperty(nil), targetProps...)
	props = append(props,
		cbomProperty{Name: "tlsanalyzer:cipher-discovery", Value: result.CipherDiscovery},
	)
	if result.CipherEvidenceIncomplete {
		props = append(props, cbomProperty{Name: "tlsanalyzer:cipher-evidence-incomplete", Value: "true"})
	}
	if result.VersionEvidence != "" {
		props = append(props, cbomProperty{Name: "tlsanalyzer:version-evidence", Value: result.VersionEvidence})
	}

	b.add(cbomComponent{
		BOMRef: ref,
		Name:   "TLSv" + version,
		CryptoProperties: cbomCrypto{
			AssetType:          "protocol",
			ProtocolProperties: &cbomProtocol{Type: "tls", Version: version, CipherSuites: suites},
		},
		Properties: props,
	})
	b.dependsOn(ref, algRefs...)
	b.dependsOn(ref, leafCert)
}

// addCertificates adds the certificate a handshake served and the rest of its
// chain, links each certificate to the next one, and returns their bom-refs,
// leaf first.
func (b *cbomBuilder) addCertificates(result scan.TLSScanResult) []string {
	if result.Certificate == nil {
		return nil
	}
	chain := []*x509.Certificate{result.Certificate}
	for _, info := range result.CertInfos {
		cert := parseCertPEM(info.PEM)
		if cert == nil || cert.Equal(result.Certificate) {
			continue
		}
		chain = append(chain, cert)
	}
	var refs []string
	for _, cert := range chain {
		refs = append(refs, b.addCertificate(cert))
	}
	for i := 0; i+1 < len(refs); i++ {
		b.dependsOn(refs[i], refs[i+1])
	}
	return refs
}

func parseCertPEM(data string) *x509.Certificate {
	block, _ := pem.Decode([]byte(data))
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return cert
}

func (b *cbomBuilder) addCertificate(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	fingerprint := hex.EncodeToString(sum[:])
	certRef := "crypto/certificate/" + fingerprint[:32]
	keyRef := "crypto/key/" + fingerprint[:32]

	sigRef := b.addAlgorithm(algSpec{name: cert.SignatureAlgorithm.String(), primitive: "signature"})
	keySpec, keyBits := certificateKeyAlgorithm(cert)
	keyAlgRef := b.addAlgorithm(keySpec)

	b.add(cbomComponent{
		BOMRef: keyRef,
		Name:   keySpec.name + " public key",
		CryptoProperties: cbomCrypto{
			AssetType: "related-crypto-material",
			RelatedCryptoMaterialProperties: &cbomRelatedMaterial{
				Type:         "public-key",
				Size:         keyBits,
				AlgorithmRef: keyAlgRef,
			},
		},
	})
	name := cert.Subject.CommonName
	if name == "" {
		name = cert.Subject.String()
	}
	b.add(cbomComponent{
		BOMRef: certRef,
		Name:   name,
		CryptoProperties: cbomCrypto{
			AssetType: "certificate",
			CertificateProperties: &cbomCertificate{
				SubjectName:           cert.Subject.String(),
				IssuerName:            cert.Issuer.String(),
				NotValidBefore:        cert.NotBefore.UTC().Format(time.RFC3339),
				NotValidAfter:         cert.NotAfter.UTC().Format(time.RFC3339),
				SignatureAlgorithmRef: sigRef,
				SubjectPublicKeyRef:   keyRef,
				CertificateFormat:     "X.509",
			},
		},
		Properties: []cbomProperty{{Name: "tlsanalyzer:sha256-fingerprint", Value: fingerprint}},
	})
	b.dependsOn(certRef, sigRef, keyRef)
	b.dependsOn(keyRef, keyAlgRef)
	return certRef
}

// certificateKeyAlgorithm describes the public key of a certificate and its
// size in bits.
func certificateKeyAlgorithm(cert *x509.Certificate) (algSpec, int) {
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := key.N.BitLen()
		return algSpec{name: fmt.Sprintf("RSA-%d", bits), primitive: "pke", paramSet: fmt.Sprint(bits)}, bits
	case *ecdsa.PublicKey:
		curve, bits := "", 0
		if key.Curve != nil && key.Curve.Params() != nil {
			curve = key.Curve.Params().Name
			bits = key.Curve.Params().BitSize
		}
		return algSpec{name: "ECDSA-" + curve, primitive: "signature", curve: curve}, bits
	case ed25519.PublicKey:
		return algSpec{name: "Ed25519", primitive: "signature", curve: "Ed25519"}, len(key) * 8
	default:
		return algSpec{name: cert.PublicKeyAlgorithm.String(), primitive: "unknown"}, 0
	}
}

// groupAlgorithm describes a key exchange group. Post-quantum and hybrid
// groups are KEMs; the others are classical key agreement.
func groupAlgorithm(name string, postQuantum bool) algSpec {
	if postQuantum {
		return algSpec{name: name, primitive: "kem", paramSet: name}
	}
	return algSpec{name: name, primitive: "key-agree", curve: name}
}

// suiteIdentifiers returns the two registry bytes of a cipher suite, such as
// 0xC0 and 0x2F, or nil when neither crypto/tls nor the raw probe catalog
// knows the suite.
func suiteIdentifiers(name string) []string {
	for _, suite := range tls.CipherSuites() {
		if suite.Name == name {
			return idBytes(suite.ID)
		}
	}
	for _, suite := range tls.InsecureCipherSuites() {
		if suite.Name == name {
			return idBytes(suite.ID)
		}
	}
	// crypto/tls does not implement every suite the raw probe can find.
	for _, suite := range tlsprobe.LegacyCipherSuites() {
		if suite.Name == name {
			return idBytes(suite.ID)
		}
	}
	return nil
}

func idBytes(id uint16) []string {
	return []string{fmt.Sprintf("0x%02X", id>>8), fmt.Sprintf("0x%02X", id&0xff)}
}

// suiteAlgorithms splits a cipher suite name into the algorithms it names: the
// key exchange, the authentication, the bulk cipher and the hash or MAC.
func suiteAlgorithms(name string) []algSpec {
	trimmed := strings.TrimPrefix(name, "TLS_")
	kxAuth, rest := "", trimmed
	if i := strings.Index(trimmed, "_WITH_"); i >= 0 {
		kxAuth, rest = trimmed[:i], trimmed[i+len("_WITH_"):]
	}
	var specs []algSpec
	if kxAuth != "" {
		parts := strings.Split(kxAuth, "_")
		switch parts[0] {
		case "ECDHE", "ECDH", "DHE", "DH":
			specs = append(specs, algSpec{name: parts[0], primitive: "key-agree"})
		case "RSA":
			specs = append(specs, algSpec{name: "RSA", primitive: "pke"})
		default:
			specs = append(specs, algSpec{name: parts[0], primitive: "other"})
		}
		if len(parts) > 1 {
			switch parts[1] {
			case "RSA", "ECDSA":
				specs = append(specs, algSpec{name: parts[1], primitive: "signature"})
			default:
				specs = append(specs, algSpec{name: parts[1], primitive: "other"})
			}
		}
	}

	tokens := strings.Split(rest, "_")
	hash := ""
	if len(tokens) > 1 {
		switch last := tokens[len(tokens)-1]; last {
		case "SHA":
			hash = "SHA-1"
			tokens = tokens[:len(tokens)-1]
		case "SHA256", "SHA384", "SHA512":
			hash = "SHA-" + strings.TrimPrefix(last, "SHA")
			tokens = tokens[:len(tokens)-1]
		}
	}
	cipher, aead := bulkCipher(strings.Join(tokens, "_"))
	specs = append(specs, cipher)
	if hash != "" {
		if aead {
			specs = append(specs, algSpec{name: hash, primitive: "hash"})
		} else {
			specs = append(specs, algSpec{name: "HMAC-" + hash, primitive: "mac"})
		}
	}
	return specs
}

// bulkCipher describes the symmetric part of a suite name and reports whether
// it is an authenticated (AEAD) cipher.
func bulkCipher(name string) (algSpec, bool) {
	switch {
	case strings.HasPrefix(name, "AES_128_"), strings.HasPrefix(name, "AES_256_"):
		bits := name[len("AES_"):len("AES_128")]
		mode := strings.TrimPrefix(name, "AES_"+bits+"_")
		spec := algSpec{name: "AES-" + bits + "-" + mode, paramSet: bits}
		quantum := 1
		if bits == "256" {
			quantum = 5
		}
		spec.classical = map[string]int{"128": 128, "256": 256}[bits]
		spec.quantum = quantum
		switch mode {
		case "GCM", "CCM":
			spec.primitive = "ae"
			spec.mode = strings.ToLower(mode)
			return spec, true
		case "CBC":
			spec.primitive = "block-cipher"
			spec.mode = "cbc"
			return spec, false
		}
		spec.primitive = "unknown"
		return spec, false
	case name == "CHACHA20_POLY1305":
		return algSpec{name: "ChaCha20-Poly1305", primitive: "ae"}, true
	case name == "3DES_EDE_CBC":
		return algSpec{name: "3DES-EDE-CBC", primitive: "block-cipher", mode: "cbc", classical: 112}, false
	case strings.HasPrefix(name, "RC4_"):
		return algSpec{name: strings.ReplaceAll(name, "_", "-"), primitive: "stream-cipher"}, false
	default:
		return algSpec{name: strings.ReplaceAll(name, "_", "-"), primitive: "unknown"}, false
	}
}
