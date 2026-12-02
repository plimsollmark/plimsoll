package sandbox

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestSeccompChecksRefuseAProfileDockerReadsOtherwise: docker reads a profile with
// encoding/json, so a key in another letter case or given twice reaches docker's field
// while plimsoll's checks, which read the profile as a map, see the other spelling or the
// other value. Each such profile is refused by every check, naming the key.
func TestSeccompChecksRefuseAProfileDockerReadsOtherwise(t *testing.T) {
	t.Parallel()
	shipped, err := os.ReadFile("../docker/seccomp.json")
	if err != nil {
		t.Fatal(err)
	}
	end := bytes.LastIndexByte(shipped, '}')
	appendKey := func(kv string) []byte {
		return []byte(string(shipped[:end]) + "," + kv + "}")
	}
	for name, c := range map[string]struct {
		raw []byte
		key string
	}{
		// Read by docker as architectures: the multiplexer checkSeccompEntries refuses.
		"Architectures": {appendKey(`"Architectures":["SCMP_ARCH_X86_64","SCMP_ARCH_X86"]`), "Architectures"},
		// Read by docker as the last defaultAction: allow by default.
		"DefaultAction after defaultAction": {appendKey(`"DefaultAction":"SCMP_ACT_ALLOW"`), "DefaultAction"},
		"defaultAction twice":               {appendKey(`"defaultAction":"SCMP_ACT_ALLOW"`), "defaultAction"},
		"a rule's Names":                    {[]byte(strings.Replace(string(shipped), `"names"`, `"Names"`, 1)), "Names"},
	} {
		t.Run(name, func(t *testing.T) {
			checks := map[string]error{"checkSeccompEntries": checkSeccompEntries(c.raw), "checkSDKSeccompShape": checkSDKSeccompShape(c.raw)}
			_, checks["deriveSDKSeccomp"] = deriveSDKSeccomp(c.raw)
			for check, err := range checks {
				if err == nil || !strings.Contains(err.Error(), `key "`+c.key+`"`) {
					t.Errorf("%s: got %v, want a refusal naming %q", check, err, c.key)
				}
			}
		})
	}
	// Every key the checks look up in the map is one seccompShape names, so a check that
	// starts reading another key cannot reopen the case gap for it unnoticed.
	src, err := os.ReadFile("docker_seccomp.go")
	if err != nil {
		t.Fatal(err)
	}
	shape := string(src[bytes.Index(src, []byte("type seccompShape struct")):])
	lookups := regexp.MustCompile(`\w\["([A-Za-z]+)"\]`).FindAllStringSubmatch(string(src), -1)
	if len(lookups) < 10 {
		t.Fatalf("found %d map lookups in docker_seccomp.go; the pattern no longer matches how the checks read", len(lookups))
	}
	for _, m := range lookups {
		if !strings.Contains(shape, "`json:\""+m[1]+"\"`") {
			t.Errorf("docker_seccomp.go reads %q from a profile, and seccompShape does not name it", m[1])
		}
	}
	if err := checkSeccompEntries(shipped); err != nil {
		t.Fatalf("the shipped profile is refused: %v", err)
	}
	if _, err := deriveSDKSeccomp(shipped); err != nil {
		t.Fatalf("no variant derives from the shipped profile: %v", err)
	}
}
