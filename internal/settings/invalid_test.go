package settings

import (
	"strings"
	"testing"
)

func TestRejectInvalidSettings(t *testing.T) {
	const model = `{"host":"stub.invalid","port":8080,"id":"stub"}`
	const valid = `{"model":` + model + `}`
	with := func(extra string) string { return `{"model":` + model + `,` + extra + `}` }
	for _, tc := range []struct {
		name, input, field string
	}{
		{"empty file", "", ""},
		{"truncated object", `{"model":`, ""},
		{"null root", "null", ""},
		{"array root", "[" + valid + "]", ""},
		{"extra object", valid + "\n{}", ""},
		{"extra scalar", valid + " false", ""},
		{"trailing garbage", valid + "#", ""},
		{"missing model", `{}`, "model"},
		{"null model", `{"model":null}`, "model"},
		{"missing host", `{"model":{"port":8080,"id":"stub"}}`, "model.host"},
		{"missing port", `{"model":{"host":"stub.invalid","id":"stub"}}`, "model.port"},
		{"missing id", `{"model":{"host":"stub.invalid","port":8080}}`, "model.id"},
		{"empty host", `{"model":{"host":"","port":8080,"id":"stub"}}`, "model.host"},
		{"empty scheme", strings.Replace(valid, `"host":`, `"scheme":"","host":`, 1), "model.scheme"},
		{"unsupported scheme", strings.Replace(valid, `"host":`, `"scheme":"file","host":`, 1), "model.scheme"},
		{"empty auth", strings.Replace(valid, `"host":`, `"auth":"","host":`, 1), "model.auth"},
		{"unsupported auth", strings.Replace(valid, `"host":`, `"auth":"basic","host":`, 1), "model.auth"},
		{"inline token", strings.Replace(valid, `"host":`, `"token":"fixture","host":`, 1), "model.token"},
		{"host with scheme", strings.Replace(valid, "stub.invalid", "https://stub.invalid", 1), "model.host"},
		{"host with port", strings.Replace(valid, "stub.invalid", "stub.invalid:80", 1), "model.host"},
		{"invalid numeric host", strings.Replace(valid, "stub.invalid", "999.1.1", 1), "model.host"},
		{"long id", strings.Replace(valid, `"stub"`, `"`+strings.Repeat("x", 513)+`"`, 1), "model.id"},
		{"blank id", `{"model":{"host":"stub.invalid","port":8080,"id":"  "}}`, "model.id"},
		{"null id", `{"model":{"host":"stub.invalid","port":8080,"id":null}}`, "model.id"},
		{"unknown section", with(`"other":{}`), "other"},
		{"unknown model field", strings.Replace(valid, `"host":`, `"path":"/","host":`, 1), "model.path"},
		{"unknown nested field", with(`"limits":{"turn":4}`), "limits.turn"},
		{"wrong case", with(`"limits":{"Turns":4}`), "limits.Turns"},
		{"duplicate section", with(`"model":` + model), "model"},
		{"duplicate nested field", with(`"limits":{"turns":2,"turns":3}`), "limits.turns"},
		{"duplicate in unknown object", with(`"other":{"nested":{"k":1,"k":2}}`), "other.nested.k"},
		// Check decoded names for duplicates before reporting the invalid port type.
		{"escaped duplicate", `{"model":{"host":"stub.invalid","port":false,"id":"a","i\u0064":"b"}}`, "model.id"},
		{"null section", with(`"limits":null`), "limits"},
		{"null override", with(`"limits":{"turns":null}`), "limits.turns"},
		{"zero turns", with(`"limits":{"turns":0}`), "limits.turns"},
		{"negative turns", with(`"limits":{"turns":-1}`), "limits.turns"},
		{"fractional turns", with(`"limits":{"turns":1.5}`), "limits.turns"},
		{"unit missing", with(`"limits":{"first_output":"30"}`), "limits.first_output"},
		{"wrong unit", with(`"limits":{"item":"2d"}`), "limits.item"},
		{"duration overflow", with(`"limits":{"item":"999999999h"}`), "limits.item"},
		{"zero duration", with(`"limits":{"first_output":"0s"}`), "limits.first_output"},
		{"negative duration", with(`"limits":{"item":"-1s"}`), "limits.item"},
		{"numeric duration", with(`"limits":{"first_output":30}`), "limits.first_output"},
		{"null duration", with(`"limits":{"item":null}`), "limits.item"},
		{"null mounts", with(`"sandbox":{"read_only_mounts":null}`), "sandbox.read_only_mounts"},
		{"relative mount", with(`"sandbox":{"read_only_mounts":["/srv/test","relative"]}`), "sandbox.read_only_mounts"},
		{"null mount", with(`"sandbox":{"read_only_mounts":[null]}`), "sandbox.read_only_mounts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rejectSettings(t, tc.input, tc.field)
		})
	}
	for field, prefix := range map[string]string{"port": `"port":`, "inner_port": `"port":8080,"inner_port":`} {
		for _, bad := range []string{"-1", "0", "65536", "80.5", `"80"`, "null"} {
			t.Run(field+" "+bad, func(t *testing.T) {
				input := strings.Replace(valid, `"port":8080`, prefix+bad, 1)
				rejectSettings(t, input, "model."+field)
			})
		}
	}
}

func rejectSettings(t *testing.T, input, field string) {
	t.Helper()
	writeSettings(t, input)
	_, err := Load()
	if err == nil {
		t.Fatal("invalid settings accepted")
	}
	if field != "" && !strings.Contains(err.Error(), field) {
		t.Fatalf("diagnostic does not identify %s", field)
	}
}
