package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"regexp"
	"strings"

	"github.com/mistgate/mistgate-bypass/dpi"
)

// Outcomes of one connection attempt. The names are what the report prints and what the JSON holds.
const (
	outOK          = "ok"
	outConnTimeout = "connect-timeout" // no answer to the SYN: looks like a block by address
	outRefused     = "connect-refused"
	outReset       = "reset"         // RST after the first bytes went out
	outClosed      = "closed"        // clean FIN where an answer was due
	outSilence     = "silence"       // connected, then nothing until the timeout
	outAlert       = "tls-alert"     // the peer answered with a TLS alert
	outStall       = "stall"         // the answer began and broke off
	outCert        = "cert-mismatch" // a certificate that does not belong to the host: an answer from someone else
	outOther       = "other"
	outSkipped     = "skipped"
	outFakeReached = "fake-reached" // the decoy got to the server: its TTL is too large for this path
	outNoAddr      = "no-address"

	outOfTime = "out of time" // the detail of what the run's time did not allow
)

// classify turns a network or TLS error into an outcome and a short text that is safe to put in the report.
func classify(err error) (outcome, detail string) {
	// What an error quotes is what the other side sent, which may name a router or an employer: it goes.
	detail = quotedRE.ReplaceAllString(scrub(err.Error()), `"…"`)
	var (
		cv *tls.CertificateVerificationError
		hn x509.HostnameError
		ua x509.UnknownAuthorityError
		ci x509.CertificateInvalidError
		oe *net.OpError
		ne net.Error
	)
	switch {
	case errors.Is(err, dpi.ErrFakeReached):
		return outFakeReached, detail
	case errors.As(err, &cv), errors.As(err, &hn), errors.As(err, &ua), errors.As(err, &ci), strings.Contains(err.Error(), "x509:"):
		// The library lists the names of the certificate it got. A program that intercepts puts its own there, so only
		// the kind of the fault is kept.
		switch {
		case errors.As(err, &hn):
			return outCert, "the certificate is for another name"
		case errors.As(err, &ua):
			return outCert, "the certificate is signed by an unknown authority"
		case errors.As(err, &ci) && ci.Reason == x509.Expired:
			return outCert, "the certificate has expired, or the computer's clock is wrong"
		}
		return outCert, "the certificate is not accepted"
	case errors.As(err, &oe) && oe.Op == "remote error": // an alert received from the peer
		return outAlert, detail
	case isRefused(err):
		return outRefused, detail
	case isReset(err):
		return outReset, detail
	case errors.As(err, &ne) && ne.Timeout():
		return outSilence, detail
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return outClosed, detail
	}
	return outOther, detail
}

// An IPv6 address may carry a zone, the name of an interface, which on Linux can hold its hardware address.
var addrRE = regexp.MustCompile(`\[?(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F]{0,4}(?:\.\d{1,3}){0,3}(?:%[^\]\s]+)?\]?(?::\d+)?|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?`)

var quotedRE = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

var inspectorRE = regexp.MustCompile(`(?i)\b(kaspersky|eset|avast|avg|dr\.?web|adguard)\b`)

var inspectorNames = map[string]string{"kaspersky": "Kaspersky", "eset": "ESET", "avast": "Avast", "avg": "AVG",
	"drweb": "Dr.Web", "dr.web": "Dr.Web", "adguard": "AdGuard"}

// inspectorOf is the antivirus or filter, from a fixed list, that signed a certificate, or nothing: the rest of the
// issuer's name stays out of the report.
func inspectorOf(issuer string) string {
	return inspectorNames[strings.ToLower(inspectorRE.FindString(issuer))]
}

// scrub removes network addresses from an error text: Go puts the local address and the resolver in them, and
// the report must not carry either.
func scrub(s string) string { return addrRE.ReplaceAllString(s, "<addr>") }
