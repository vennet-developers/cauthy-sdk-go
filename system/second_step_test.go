package system

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A member's second step is yes, no or not said, and the last is never read
// as no: an older Cauthy, or one that could not tell, leaves the field out.
func TestListMembersSaysWhoHasASecondStep(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/token") {
			w.Write([]byte(`{"access_token":"sys-1","expires_in":600}`))
			return
		}
		w.Write([]byte(`{"data":[{"user_id":"ana","second_step":true},{"user_id":"luis","second_step":false},{"user_id":"eva"}],"total_count":3}`))
	}))
	defer srv.Close()
	c, err := New(Options{Issuer: srv.URL, ClientID: "acme-crm", ClientSecret: "s3cret"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.ListMembers(context.Background(), "o1")
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %v", got, err)
	}
	if s := got[0].SecondStep; s == nil || !*s {
		t.Errorf("ana: %v, want true", s)
	}
	if s := got[1].SecondStep; s == nil || *s {
		t.Errorf("luis: %v, want false", s)
	}
	if s := got[2].SecondStep; s != nil {
		t.Errorf("eva: %v, want it not said", *s)
	}
}
