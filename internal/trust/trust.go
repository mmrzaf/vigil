// Package trust decides who a login is.
package trust

import (
	"net/netip"

	"github.com/mmrzaf/vigil/internal/answer"
	"github.com/mmrzaf/vigil/internal/fact"
)

// ConsoleMethod is the method of a login at the provider's console.
const ConsoleMethod = "console"

const keyMethod = "publickey"

// Judge returns the author of a login and completes the login with why. The
// addresses in beside are those the owner's laptop is connected from now.
func Judge(book *answer.Book, host string, login fact.Login, beside []netip.Addr) (fact.Author, fact.Login) {
	stranger := func(why fact.LoginReason, name string) (fact.Author, fact.Login) {
		login.Why = why
		return fact.Author{Kind: fact.Stranger, Name: name}, login
	}

	if login.Method == ConsoleMethod {
		login.Why = fact.Console
		return fact.Author{Kind: fact.Owner, Name: "console"}, login
	}
	if login.Method != keyMethod || login.Key == "" {
		return stranger(fact.NoKey, "")
	}
	key, approved := book.KeyOn(host, login.Key)
	if !approved {
		return stranger(fact.UnknownKey, "")
	}
	login.KeyName = key.Name
	if key.Role != answer.Person {
		login.Why = fact.RobotKey
		return fact.Author{Kind: fact.Robot, Name: key.Name}, login
	}

	address, err := netip.ParseAddr(login.Address)
	if err != nil {
		return stranger(fact.UnknownPlace, key.Name)
	}
	address = address.Unmap().WithZone("")
	known, shared := book.Vouches(host, address)
	// Anyone on the host can come from its own address, and anyone behind a
	// relay from the relay's.
	if address.IsLoopback() || address.IsUnspecified() || shared {
		return stranger(fact.UnknownPlace, key.Name)
	}
	if known {
		login.Why = fact.KnownPlace
		return fact.Author{Kind: fact.Owner, Name: key.Name}, login
	}
	for _, near := range beside {
		if near.Unmap().WithZone("") == address {
			login.Why = fact.BesideLaptop
			return fact.Author{Kind: fact.Owner, Name: key.Name}, login
		}
	}
	return stranger(fact.UnknownPlace, key.Name)
}

// PlaceOf returns the network to approve when the owner says an address was
// theirs: wide enough for a provider to hand out the next address in it, and
// no wider.
func PlaceOf(address netip.Addr) netip.Prefix {
	address = address.Unmap().WithZone("")
	bits := 24
	if address.Is6() {
		bits = 56
	}
	prefix, err := address.Prefix(bits)
	if err != nil {
		return netip.Prefix{}
	}
	return prefix
}
