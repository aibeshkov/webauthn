package webauthn

import (
	"testing"

	"github.com/tinylib/msgp/msgp"
)

// A msgpack map whose "allow", "params" or the extensions' "req" array
// member declares an element count far larger than the bytes actually
// present must be rejected, rather than being used directly to size a
// slice allocation.
func TestSessionDataUnmarshalMsgRejectsOversizedArrayHeader(t *testing.T) {
	cases := map[string]func() []byte{
		"allow": func() []byte {
			b := msgp.AppendMapHeader(nil, 1)
			b = msgp.AppendString(b, "allow")
			b = msgp.AppendArrayHeader(b, 2000000000)
			return b
		},
		"params": func() []byte {
			b := msgp.AppendMapHeader(nil, 1)
			b = msgp.AppendString(b, "params")
			b = msgp.AppendArrayHeader(b, 2000000000)
			return b
		},
		"exts.req": func() []byte {
			b := msgp.AppendMapHeader(nil, 1)
			b = msgp.AppendString(b, "exts")
			b = msgp.AppendMapHeader(b, 1)
			b = msgp.AppendString(b, "req")
			b = msgp.AppendArrayHeader(b, 2000000000)
			return b
		},
	}

	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			var sd SessionData
			_, err := sd.UnmarshalMsg(build())
			if err == nil {
				t.Fatalf("expected UnmarshalMsg to reject an oversized declared array length, got no error")
			}
		})
	}
}
