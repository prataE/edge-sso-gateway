package oidc

import (
	"testing"
	"time"
)

func TestHandoffBoundAndSingleUse(t *testing.T) {
	var tickets Tickets
	v := Transit{App: "company", Domain: "company.example.test", Return: "/threads/1?a=2", Browser: Binding("browser")}
	key, ok := tickets.Issue(v, time.Minute)
	if !ok {
		t.Fatal("issue failed")
	}
	if _, ok := tickets.Take(key, func(v Transit) bool { return v.Domain == "other.example.test" }); ok {
		t.Fatal("accepted wrong device")
	}
	if _, ok := tickets.Take(key, func(v Transit) bool { return v.Browser == Binding("wrong") }); ok {
		t.Fatal("accepted wrong browser")
	}
	if got, ok := tickets.Take(key, func(candidate Transit) bool { return candidate == v }); !ok || got.Return != v.Return {
		t.Fatal("valid handoff rejected")
	}
	if _, ok := tickets.Take(key, nil); ok {
		t.Fatal("handoff replay accepted")
	}
	key, _ = tickets.Issue(v, -time.Second)
	if _, ok := tickets.Take(key, nil); ok {
		t.Fatal("expired handoff accepted")
	}
}
