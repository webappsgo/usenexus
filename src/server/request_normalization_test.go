package server

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/server/service"
)

func TestNormalizeRequestModelTrimsTextAndRejectsSecretWhitespace(t *testing.T) {
	type request struct {
		Name     string `json:"name"`
		Password string `json:"password" secret:"true"`
		Nested   struct {
			Label string `json:"label"`
		} `json:"nested"`
		Tags   []string       `json:"tags"`
		Labels map[string]any `json:"labels"`
	}
	input := request{Name: "  User  ", Password: "ValidPassword9!", Tags: []string{" first ", "second "}, Labels: map[string]any{"description": " value "}}
	input.Nested.Label = " Nested "
	if err := normalizeRequestModel(&input); err != nil {
		t.Fatal(err)
	}
	if input.Name != "User" || input.Nested.Label != "Nested" || input.Tags[0] != "first" || input.Tags[1] != "second" || input.Labels["description"] != "value" || input.Password != "ValidPassword9!" {
		t.Fatalf("normalized request = %+v", input)
	}
	input.Password = " ValidPassword9!"
	if err := normalizeRequestModel(&input); err != errInvalidSecretInput {
		t.Fatalf("secret normalization error = %v, want %v", err, errInvalidSecretInput)
	}
	if input.Password != " ValidPassword9!" {
		t.Fatal("secret input was modified while being rejected")
	}
}

func TestParseLimitedFormTrimsTextAndRejectsSecretWhitespace(t *testing.T) {
	form := url.Values{"name": {"  User  "}, "password": {"ValidPassword9!"}}
	request := httptest.NewRequest("POST", "/", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := parseLimitedForm(httptest.NewRecorder(), request, 1024, "password"); err != nil {
		t.Fatalf("valid form secret was rejected: %v", err)
	}
	if request.Form.Get("name") != "User" || request.Form.Get("password") != "ValidPassword9!" {
		t.Fatalf("form values after normalization = %#v", request.Form)
	}

	invalid := url.Values{"password": {" ValidPassword9!"}}
	request = httptest.NewRequest("POST", "/", strings.NewReader(invalid.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := parseLimitedForm(httptest.NewRecorder(), request, 1024, "password"); err != service.ErrPasswordSurroundingWhitespace {
		t.Fatalf("form secret validation error = %v", err)
	}
	if request.Form.Get("password") != " ValidPassword9!" {
		t.Fatal("invalid secret input was modified while being rejected")
	}
}

func TestRequestJSONDecoderNormalizesAndRejectsSecretInputs(t *testing.T) {
	type request struct {
		Name     string `json:"name"`
		Password string `json:"password" secret:"true"`
	}
	var input request
	if err := newRequestJSONDecoder(strings.NewReader(`{"name":"  User  ","password":"ValidPassword9!"}`)).Decode(&input); err != nil {
		t.Fatal(err)
	}
	if input.Name != "User" || input.Password != "ValidPassword9!" {
		t.Fatalf("decoded and normalized request = %+v", input)
	}
	if err := newRequestJSONDecoder(strings.NewReader(`{"password":" ValidPassword9!"}`)).Decode(&input); err != errInvalidSecretInput {
		t.Fatalf("password whitespace error = %v, want %v", err, errInvalidSecretInput)
	}
}
