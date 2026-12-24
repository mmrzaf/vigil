package judge

import (
	"slices"
	"testing"

	"github.com/mmrzaf/vigil/internal/fact"
)

func author(kind fact.AuthorKind) fact.Author { return fact.Author{Kind: kind, Name: "x", Origin: "o"} }

func TestTheTable(t *testing.T) {
	door := func(who fact.AuthorKind, class fact.DoorClass, outcome fact.Outcome, details ...fact.Detail) fact.Fact {
		return fact.Fact{Kind: fact.DoorChanged, Author: author(who), Outcome: outcome,
			Door: &fact.Door{Class: class, Change: fact.Modified, Path: "/x", Details: details}}
	}
	added := fact.Detail{Change: fact.Added, What: fact.KeyDetail, Name: "k"}
	removed := fact.Detail{Change: fact.Removed, What: fact.KeyDetail, Name: "k"}
	login := func(who fact.AuthorKind, why fact.LoginReason, failures int) fact.Fact {
		return fact.Fact{Kind: fact.LoginStarted, Author: author(who), Login: &fact.Login{Why: why, Failures: failures}}
	}
	program := func(who fact.AuthorKind, outcome fact.Outcome, rule fact.Rule, reasons ...fact.Reason) fact.Fact {
		return fact.Fact{Kind: fact.ProgramStarted, Author: author(who), Outcome: outcome, Rule: rule,
			Program: &fact.Program{Path: "/x", Reasons: reasons}}
	}
	reach := func(who fact.AuthorKind, class fact.SocketClass, outcome fact.Outcome) fact.Fact {
		return fact.Fact{Kind: fact.SocketReached, Author: author(who), Outcome: outcome, Socket: &fact.Socket{Class: class}}
	}
	port := func(who fact.AuthorKind, public bool, outcome fact.Outcome) fact.Fact {
		return fact.Fact{Kind: fact.PortOpened, Author: author(who), Outcome: outcome, Network: &fact.Network{Port: 80, Public: public}}
	}
	container := func(who fact.AuthorKind, access ...string) fact.Fact {
		return fact.Fact{Kind: fact.ContainerStarted, Author: author(who),
			Container: &fact.Container{Name: "shop", ImageID: "two", Previous: "one", Access: access, Gained: access}}
	}
	power := func(who fact.AuthorKind, name string, outcome fact.Outcome) fact.Fact {
		return fact.Fact{Kind: fact.PowerUsed, Author: author(who), Outcome: outcome, Power: name}
	}
	self := fact.Fact{Kind: fact.ProcessTouched, Author: author(fact.Service), Rule: fact.RuleSelf, Outcome: fact.Refused}

	shell := func(also ...fact.Reason) fact.Fact {
		return fact.Fact{Kind: fact.ProgramStarted, Author: author(fact.Service), Outcome: fact.Seen, Rule: fact.RuleProgram,
			Program: &fact.Program{Path: "/bin/busybox sh", Reasons: append(also, fact.NewProgram)}}
	}
	for name, c := range map[string]struct {
		fact fact.Fact
		want Verdict
		code string
	}{
		// Good authors are quiet, except when there is a new way in.
		"owner logs in":                       {login(fact.Owner, fact.KnownPlace, 0), Quiet, "ordinary"},
		"owner logs in after typing wrong":    {login(fact.Owner, fact.KnownPlace, 50), Quiet, "ordinary"},
		"owner edits a unit":                  {door(fact.Owner, fact.Units, fact.Seen), Quiet, "ordinary"},
		"owner adds a key":                    {door(fact.Owner, fact.Keys, fact.Seen, added), Notice, "new-way-in"},
		"owner removes a key":                 {door(fact.Owner, fact.Keys, fact.Seen, removed), Quiet, "ordinary"},
		"an upgrade replaces a program":       {door(fact.System, fact.Programs, fact.Seen), Quiet, "ordinary"},
		"a package adds an account":           {door(fact.System, fact.Accounts, fact.Seen, added), Notice, "new-way-in"},
		"a package adds a service account":    {door(fact.System, fact.Accounts, fact.Seen, fact.Detail{Change: fact.Added, What: fact.ServiceAccount}), Quiet, "ordinary"},
		"an account becomes root":             {door(fact.Owner, fact.Accounts, fact.Seen, fact.Detail{Change: fact.Modified, What: fact.AccountDetail}), Notice, "new-way-in"},
		"owner lets passwords in":             {door(fact.Owner, fact.LoginRule, fact.Seen, fact.Detail{What: fact.WeakerDetail}), Notice, "weaker-login"},
		"owner deploys":                       {container(fact.Owner), Quiet, "ordinary"},
		"a pipeline deploys":                  {container(fact.Service), Quiet, "ordinary"},
		"owner starts a privileged container": {container(fact.Owner, "privileged"), Notice, "container-as-root"},
		"owner opens a public port":           {port(fact.Owner, true, fact.Seen), Notice, "new-public-port"},
		"owner opens a private port":          {port(fact.Owner, false, fact.Seen), Quiet, "ordinary"},
		"a robot logs in":                     {login(fact.Robot, fact.RobotKey, 0), Quiet, "ordinary"},
		"the console":                         {login(fact.Owner, fact.Console, 0), Quiet, "ordinary"},
		"logged in before Vigil came":         {login(fact.Owner, fact.BeforeVigil, 0), Notice, "already-there"},
		"a deploy opens a public port": {fact.Fact{Kind: fact.PortOpened, Outcome: fact.Seen,
			Author: fact.Author{Kind: fact.Service, Name: "pipeline", Via: "docker"}, Network: &fact.Network{Port: 80, Public: true}}, Notice, "new-public-port"},
		"the recovery code": {login(fact.Owner, fact.RecoveryCode, 0), Notice, "recovery-used"},

		// Logins of strangers.
		"unknown key":                {login(fact.Stranger, fact.UnknownKey, 0), Page, "stranger-login"},
		"password":                   {login(fact.Stranger, fact.NoKey, 0), Page, "stranger-login"},
		"unidentified login":         {login(fact.Stranger, fact.Unlabelled, 0), Page, "stranger-login"},
		"approved key, new place":    {login(fact.Stranger, fact.UnknownPlace, 2), Notice, "unconfirmed-login"},
		"the same after many tries":  {login(fact.Stranger, fact.UnknownPlace, 40), Page, "login-after-attempts"},
		"stranger looks around":      {program(fact.Stranger, fact.Seen, ""), Quiet, "ordinary"},
		"stranger runs sudo":         {program(fact.Stranger, fact.Refused, fact.RuleStranger, fact.GainsRoot), Page, "stranger-wants-power"},
		"stranger adds a key":        {door(fact.Stranger, fact.Keys, fact.WouldRefuse), Page, "stranger-changed-door"},
		"stranger reaches Docker":    {reach(fact.Stranger, fact.Docker, fact.Refused), Page, "stranger-wants-power"},
		"stranger reaches a cache":   {reach(fact.Stranger, fact.OtherSock, fact.Refused), Quiet, "ordinary"},
		"stranger connects onwards":  {fact.Fact{Kind: fact.WentOut, Author: author(fact.Stranger), Outcome: fact.Refused}, Page, "stranger-moves-on"},
		"stranger reads a secret":    {fact.Fact{Kind: fact.FileRead, Author: author(fact.Stranger), Outcome: fact.Refused}, Quiet, "ordinary"},
		"stranger writes a file":     {fact.Fact{Kind: fact.FileWritten, Author: author(fact.Stranger), Outcome: fact.Refused}, Notice, "stranger-touches-others"},
		"stranger loads kernel code": {power(fact.Stranger, "sys_module", fact.Refused), Page, "stranger-wants-power"},
		"stranger as root lists /":   {power(fact.Stranger, "dac_read_search", fact.Refused), Quiet, "ordinary"},

		// Services.
		"a shell on the network, armed":      {program(fact.Service, fact.Refused, fact.RuleShell, fact.OnNetwork), Page, "shell-on-network"},
		"a shell on the network, rehearsing": {program(fact.Service, fact.WouldRefuse, fact.RuleShell, fact.OnNetwork), Page, "shell-on-network"},
		"a new program while learning":       {program(fact.Service, fact.WouldRefuse, fact.RuleProgram, fact.NewProgram), Quiet, "ordinary"},
		"a new program after a deploy":       {program(fact.Service, fact.Seen, fact.RuleProgram, fact.NewProgram), Quiet, "ordinary"},
		"a new program when armed":           {program(fact.Service, fact.Refused, fact.RuleProgram, fact.NewProgram), Page, "new-behavior-refused"},
		"the first shell while it runs":      {shell(), Page, "first-shell"},
		"a shell while it starts":            {shell(fact.AtStartup), Quiet, "ordinary"},
		"a shell the owner asked for":        {shell(fact.OnRequest), Quiet, "ordinary"},
		"a program from memory":              {program(fact.Service, fact.WouldRefuse, fact.RuleProgram, fact.NewProgram, fact.InMemory), Page, "foreign-program"},
		"a program copied into a container":  {program(fact.Service, fact.Refused, fact.RuleProgram, fact.NotInImage), Page, "foreign-program"},
		"a copied shell on the network":      {program(fact.Service, fact.Refused, fact.RuleProgram, fact.NewProgram, fact.OnNetwork), Page, "program-on-network"},
		"a service writes a unit":            {door(fact.Service, fact.Units, fact.Refused), Page, "service-changed-door"},
		"certbot does what it does":          {door(fact.Service, fact.Units, fact.Seen), Quiet, "ordinary"},
		"a service reaches Docker":           {reach(fact.Service, fact.Docker, fact.WouldRefuse), Page, "service-wants-control"},
		"a service finds the bus":            {reach(fact.Service, fact.Bus, fact.WouldRefuse), Quiet, "ordinary"},
		"a service goes out first":           {fact.Fact{Kind: fact.WentOut, Author: author(fact.Service), Outcome: fact.WouldRefuse}, Quiet, "ordinary"},
		"a database goes out when armed":     {fact.Fact{Kind: fact.WentOut, Author: author(fact.Service), Outcome: fact.Refused}, Page, "new-behavior-refused"},
		"a service starts a strong container": {fact.Fact{Kind: fact.ContainerStarted, Author: author(fact.Service), Outcome: fact.Seen,
			Container: &fact.Container{Name: "helper", Gained: []string{"privileged"}}}, Page, "service-gave-control"},
		"a service signals Vigil":           {self, Page, "vigil-attacked"},
		"a service opens a new public port": {port(fact.Service, true, fact.WouldRefuse), Page, "new-port-of-service"},
		"a service opens its usual port":    {port(fact.Service, true, fact.Seen), Quiet, "ordinary"},
		"a robot does something new":        {door(fact.Robot, fact.Keys, fact.WouldRefuse), Page, "service-changed-door"},

		// Nobody saw it.
		"a key appeared":          {door(fact.Unknown, fact.Keys, fact.Seen, added), Page, "unseen-door"},
		"a key vanished":          {door(fact.Unknown, fact.Keys, fact.Seen, removed), Page, "unseen-door"},
		"a config file changed":   {door(fact.Unknown, fact.Config, fact.Seen), Notice, "unseen-change"},
		"a container was swapped": {container(fact.Unknown), Page, "unseen-container"},
		"a port nobody explains":  {port(fact.Unknown, true, fact.Seen), Page, "unseen-port"},

		// Vigil.
		"the journal was damaged":  {fact.Fact{Kind: fact.JournalDamaged, Author: author(fact.System)}, Page, "journal-damaged"},
		"rules let go":             {fact.Fact{Kind: fact.RulesRest, Author: author(fact.System)}, Page, "rules-rest"},
		"a forged answer":          {fact.Fact{Kind: fact.AnswerRefused, Author: author(fact.Unknown)}, Page, "answer-refused"},
		"Vigil was stopped":        {fact.Fact{Kind: fact.SensorStopping, Author: author(fact.System)}, Notice, "vigil-stopped"},
		"the owner upgrades Vigil": {door(fact.Owner, fact.Self, fact.Seen), Quiet, "ordinary"},
		"a service edits Vigil":    {door(fact.Service, fact.Self, fact.Refused), Page, "vigil-attacked"},
	} {
		got := Of(c.fact)
		if got.Verdict != c.want || got.Code != c.code {
			t.Errorf("%s: %s by %s, want %s by %s", name, got.Verdict, got.Code, c.want, c.code)
		}
	}
}

func TestEveryLineCanDecide(t *testing.T) {
	var codes []string
	for _, line := range Table {
		if slices.Contains(codes, line.Code) {
			t.Errorf("two lines are called %s", line.Code)
		}
		codes = append(codes, line.Code)
		if line.Why == "" {
			t.Errorf("%s has no reason", line.Code)
		}
	}
}

// A fact from a stolen host may lack the part its kind promises.
func TestJudgesIncompleteFacts(t *testing.T) {
	kinds := []fact.Kind{fact.DoorChanged, fact.ProgramStarted, fact.SocketReached, fact.WentOut, fact.PowerUsed,
		fact.ProcessTouched, fact.PortOpened, fact.LoginStarted, fact.ContainerStarted, "never.heard.of"}
	for _, kind := range kinds {
		for _, who := range []fact.AuthorKind{fact.Owner, fact.Stranger, fact.Service, fact.Unknown, "nobody"} {
			for _, outcome := range []fact.Outcome{"", fact.Seen, fact.Refused} {
				Of(fact.Fact{Kind: kind, Author: author(who), Outcome: outcome})
			}
		}
	}
}
