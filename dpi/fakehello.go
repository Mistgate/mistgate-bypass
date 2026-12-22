package dpi

import "crypto/rand"

const (
	fakeLen  = 517 // the size of a browser's ClientHello without a post-quantum key share
	stunLen  = 100
	stunName = "stun"
)

// fakeBytes is the decoy of a "fake" spec: at most limit bytes, nil when limit is too small for one.
func fakeBytes(name string, limit int) []byte {
	if name == stunName {
		return fakeSTUN(min(stunLen, limit) &^ 3)
	}
	return fakeHello(name, min(fakeLen, limit))
}

// fakeHello builds a ClientHello for name that is one TLS record of exactly n bytes, or nil when n is too small.
// It is complete, so that a server which receives it answers at once, and poisoned: it offers compression method 1
// and not 0. OpenSSL, BoringSSL and Go refuse that with an alert, so with them a TTL too large costs one failed
// attempt and does not pass for a connection that opened; mbedTLS may answer it in TLS 1.2.
func fakeHello(name string, n int) []byte {
	var random [3 * 32]byte // random, session id, key share
	rand.Read(random[:])
	u16 := func(b []byte, v ...int) []byte {
		for _, x := range v {
			b = append(b, byte(x>>8), byte(x))
		}
		return b
	}
	var ext []byte
	add := func(typ int, body []byte) { ext = append(u16(ext, typ, len(body)), body...) }
	add(0, append(append(u16(nil, len(name)+3), 0), append(u16(nil, len(name)), name...)...)) // server_name
	add(23, nil)                                                                              // extended_master_secret
	add(0xff01, []byte{0})                                                                    // renegotiation_info
	add(10, u16(nil, 6, 29, 23, 24))                                                          // supported_groups
	add(11, []byte{1, 0})                                                                     // ec_point_formats
	add(16, []byte("\x00\x0c\x02h2\x08http/1.1"))                                             // ALPN
	add(13, u16(nil, 16, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601))     // signature_algorithms
	add(51, append(u16(nil, 36, 29, 32), random[64:]...))                                     // key_share, x25519
	add(45, []byte{1, 1})                                                                     // psk_key_exchange_modes
	add(43, []byte{4, 3, 4, 3, 3})                                                            // supported_versions

	body := append([]byte{3, 3}, random[:32]...)
	body = append(append(body, 32), random[32:64]...)
	body = u16(body, 18, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8)
	body = append(body, 1, 1) // compression_methods: the poison

	// What is left up to n goes into the padding extension, which is last: 5 bytes of record header, 4 of
	// handshake header, 2 of the extensions' length and 4 of its own header are counted with the rest.
	pad := n - (5 + 4 + len(body) + 2 + len(ext) + 4)
	if pad < 0 {
		return nil
	}
	add(21, make([]byte, pad))
	body = append(u16(body, len(ext)), ext...)
	out := u16([]byte{0x16, 3, 1}, len(body)+4)
	out = u16(append(out, 1, 0), len(body))
	return append(out, body...)
}

// fakeSTUN is a STUN binding request of n bytes, n a multiple of 4: something that is not TLS at all, after which
// some filters stop looking at the connection. A TLS server drops it at the first record header.
func fakeSTUN(n int) []byte {
	if n < 24 {
		return nil
	}
	b := make([]byte, n)
	copy(b, []byte{0, 1, byte((n - 20) >> 8), byte(n - 20), 0x21, 0x12, 0xa4, 0x42})
	rand.Read(b[8:20])                                                  // transaction id
	copy(b[20:], []byte{0x80, 0x22, byte((n - 24) >> 8), byte(n - 24)}) // one SOFTWARE attribute, of zeros
	return b
}
