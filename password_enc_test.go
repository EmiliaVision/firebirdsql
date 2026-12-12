package firebirdsql

// EmiliaVision fork tests: Legacy_Auth pre-hashed credential replay.
//
// Some Firebird servers (e.g. managed Firebird 2.5 hosts) only accept the
// Legacy_Auth plugin, whose wire credential is the DES crypt hash of the
// password. When the plaintext password is unknown but the hash was captured
// from the wire, the password_enc option replays the hash verbatim instead of
// re-hashing it (re-hashing a hash fails the server-side comparison).

import (
	"bufio"
	"bytes"
	"math/big"
	"testing"

	"gitlab.com/nyarla/go-crypt"
)

const (
	// encTestToken is an 11-char Legacy_Auth DES crypt hash with the salt
	// prefix stripped, the only shape Legacy_Auth accepts as a credential.
	encTestToken = "rvCSrA0PKUw"
)

func TestLegacyAuthHashVerbatimWhenPreHashed(t *testing.T) {
	pre := &wireProtocol{passwordPreHashed: true}
	if got := string(pre.legacyAuthHash(encTestToken)); got != encTestToken {
		t.Errorf("legacyAuthHash with password_enc = %q, want the token verbatim %q", got, encTestToken)
	}
	re := &wireProtocol{}
	want := string(crypt.Crypt(encTestToken, "9z")[2:])
	if got := string(re.legacyAuthHash(encTestToken)); got != want {
		t.Errorf("legacyAuthHash without password_enc = %q, want the re-hashed %q", got, want)
	}
}

func TestUIDCarriesPreHashedCredential(t *testing.T) {
	p := &wireProtocol{passwordPreHashed: true}
	uid := p.uid("SYSDBA", encTestToken, "Legacy_Auth", defaultAuthPlugins, false, big.NewInt(0))
	if !bytes.Contains(uid, []byte(encTestToken)) {
		t.Errorf("uid does not carry the pre-hashed credential verbatim: %x", uid)
	}
	if !bytes.Contains(uid, []byte("Legacy_Auth")) {
		t.Errorf("uid does not advertise Legacy_Auth: %x", uid)
	}
	// The re-hashed token must NOT be what goes out; that's the bug the fork fixes.
	rehashed := crypt.Crypt(encTestToken, "9z")[2:]
	if bytes.Contains(uid, []byte(rehashed)) && !bytes.Contains(uid, []byte(encTestToken)) {
		t.Errorf("uid carried the re-hashed credential %q instead of the token", rehashed)
	}
}

func TestPasswordItemCarriesPreHashedCredentialBelow13(t *testing.T) {
	p := &wireProtocol{protocolVersion: 12, passwordPreHashed: true}
	item := p.passwordItem(isc_dpb_password_enc, encTestToken)
	want := append([]byte{isc_dpb_password_enc, byte(len(encTestToken))}, encTestToken...)
	if !bytes.Equal(item, want) {
		t.Errorf("passwordItem = %x, want %x", item, want)
	}
}

func TestLegacyPluginAuthDataIsVerbatimWhenPreHashed(t *testing.T) {
	// A server selecting Legacy_Auth must receive the pre-hashed credential as
	// the auth data, never a re-hash of it.
	var f acceptFrame
	f.authAccept(op_cond_accept, PROTOCOL_VERSION13, nil, "Legacy_Auth")
	f.opResponseFrame(0, nil) // reply to the op_cont_auth a client would send

	clientPublic, clientSecret, err := getClientSeed()
	if err != nil {
		t.Fatalf("getClientSeed: %v", err)
	}
	options := testConnectOptions()
	options["auth_plugin_name"] = "Legacy_Auth"
	options["wire_crypt"] = "false"
	options["password_enc"] = "true"

	p := testProtocol(f.bytes())
	p.conn.writer = bufio.NewWriter(new(bytes.Buffer))
	if err := p._parse_connect_response("SYSDBA", encTestToken, options, clientPublic, clientSecret); err != nil {
		t.Fatalf("err = %v, want the pre-hashed login accepted", err)
	}
	if string(p.authData) != encTestToken {
		t.Errorf("authData = %q, want the pre-hashed credential verbatim %q", p.authData, encTestToken)
	}
}

func TestParseDSNPasswordEnc(t *testing.T) {
	dsn, err := parseDSN("SYSDBA:rvCSrA0PKUw@localhost:3050/db.fdb?password_enc=true&auth_plugin_name=Legacy_Auth")
	if err != nil {
		t.Fatalf("parseDSN: %v", err)
	}
	if dsn.options["password_enc"] != "true" {
		t.Errorf("password_enc = %q, want true", dsn.options["password_enc"])
	}
	if _, err := parseDSN("SYSDBA:x@localhost:3050/db.fdb?password_enc=maybe"); err == nil {
		t.Error("parseDSN accepted an invalid password_enc value; want an error")
	}
}
