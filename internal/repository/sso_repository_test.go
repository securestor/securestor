package repository

import (
	"reflect"
	"testing"
)

func TestSSOMappingAttributesKeepsStrings(t *testing.T) {
	got := ssoMappingAttributes([]byte(`{"department": "eng", "groups": ["a"], "level": 3}`))
	if want := map[string]string{"department": "eng"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := ssoMappingAttributes(nil); got != nil {
		t.Fatalf("nil attributes: got %v", got)
	}
	if got := ssoMappingAttributes([]byte("[1,2]")); got != nil {
		t.Fatalf("non-object attributes: got %v", got)
	}
}
