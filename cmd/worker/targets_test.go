package main

import "testing"

func TestValidateTarget(t *testing.T) {
	lab, err := parseAllowed("172.30.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	ok := map[string]string{
		"8.8.8.8":         "8.8.8.8",
		" 8.8.8.8 ":       "8.8.8.8",
		"1.2.3.0/24":      "1.2.3.0/24",
		"172.30.0.10":     "172.30.0.10",   // test lab allow-list
		"172.30.0.0/28":   "172.30.0.0/28", // inside the allow-list
		"2606:4700::1111": "2606:4700::1111",
	}
	for in, want := range ok {
		got, err := validateTarget(in, lab)
		if err != nil || got != want {
			t.Errorf("validateTarget(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	// Every value the real queue held, plus other things that must never be scanned.
	bad := []string{
		"127.0.0.1", "172.17.160.1", " 10.0.0.227/24", "10.0.029.3001", " 10.0.0.1 -  10.0.0.227",
		"192.168.1.10", "169.254.169.254", "100.64.0.1", "224.0.0.1", "0.0.0.0", "::1", "fe80::1",
		"1.2.0.0/16",    // too large
		"172.30.0.0/16", // bigger than the allow-list, overlaps private space
		"8.0.0.0/4",     // huge
		"", "example.com", "1.1.1.1,8.8.8.8",
	}
	for _, in := range bad {
		if got, err := validateTarget(in, lab); err == nil {
			t.Errorf("validateTarget(%q) accepted as %q, want rejection", in, got)
		}
	}
}

func TestParseAllowedRejectsGarbage(t *testing.T) {
	if _, err := parseAllowed("172.30.0.0/24, nope"); err == nil {
		t.Fatal("want error for a non-CIDR entry")
	}
}
