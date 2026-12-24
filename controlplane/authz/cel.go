package authz

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"

	"github.com/Vasant18/veil/controlplane/policy"
)

// costLimit bounds what one rule may spend on one call, so a rule built to
// loop over a large argument cannot stall the decision.
const costLimit = 200_000

var env = func() *cel.Env {
	dyn := cel.MapType(cel.StringType, cel.DynType)
	e, err := cel.NewEnv(
		cel.Variable("agent", dyn),
		cel.Variable("call", dyn),
		cel.Variable("token", dyn),
		cel.Variable("risk", dyn),
		cel.Variable("now", dyn),
		cel.EnableMacroCallTracking(),
	)
	if err != nil {
		panic(err)
	}
	return e
}()

type program struct{ prg cel.Program }

// compile checks a rule: it must parse, give true or false, and call only
// what the data plane's own rules may call.
func compile(rule string) (*program, error) {
	if strings.TrimSpace(rule) == "" {
		return nil, fmt.Errorf("when is empty")
	}
	checked, iss := env.Compile(rule)
	if iss.Err() != nil {
		return nil, iss.Err()
	}
	if !checked.OutputType().IsExactType(types.BoolType) {
		return nil, fmt.Errorf("gives %s, not true or false: compare it, as in `... == true`", checked.OutputType())
	}
	if bad := policy.Unsupported(checked); len(bad) > 0 {
		return nil, fmt.Errorf("cannot use %s", strings.Join(bad, ", "))
	}
	prg, err := env.Program(checked, cel.CostLimit(costLimit), cel.EvalOptions(cel.OptTrackCost))
	if err != nil {
		return nil, err
	}
	return &program{prg}, nil
}

func (p *program) holds(vars map[string]any) (bool, error) {
	out, _, err := p.prg.Eval(vars)
	if err != nil {
		return false, err
	}
	b, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("gave %v, not true or false", out)
	}
	return b, nil
}

// vars is what a rule can read.
func (in *Input) vars() (map[string]any, error) {
	var args any = map[string]any{}
	if len(bytes.TrimSpace(in.Args)) > 0 {
		if err := checkArgs(in.Args); err != nil {
			return nil, fmt.Errorf("arguments: %w", err)
		}
		dec := json.NewDecoder(bytes.NewReader(in.Args))
		dec.UseNumber()
		if err := dec.Decode(&args); err != nil {
			return nil, fmt.Errorf("arguments: %w", err)
		}
	}
	attrs := map[string]any{}
	for k, v := range in.Agent.Attrs {
		attrs[k] = v
	}
	roles := make([]any, 0, len(in.Agent.Roles))
	for _, r := range in.Agent.Roles {
		roles = append(roles, r)
	}
	scopes, age, left := []any{}, int64(0), int64(0)
	if in.Claims != nil {
		for _, s := range in.Claims.Scopes {
			scopes = append(scopes, s)
		}
		age, left = in.Now.Unix()-in.Claims.Iat, in.Claims.Exp-in.Now.Unix()
	}
	factors := map[string]any{}
	for k, v := range in.Risk.Factors {
		factors[k] = int64(v)
	}
	now := in.Now.UTC()
	return map[string]any{
		"agent": map[string]any{"name": in.Agent.Name, "owner": in.Agent.Owner, "roles": roles, "attrs": attrs},
		"call":  map[string]any{"plane": in.Plane, "server": in.Server, "tool": in.Tool, "args": numbers(args)},
		"token": map[string]any{"scopes": scopes, "age": age, "left": left},
		"risk":  map[string]any{"score": int64(in.Risk.Score), "factors": factors},
		"now": map[string]any{
			"hour": int64(now.Hour()), "weekday": int64(now.Weekday()),
			"time": now.Format(time.RFC3339), "unix": now.Unix(),
		},
	}, nil
}

const maxDepth = 64

// checkArgs refuses arguments that two readers could read two ways, so that
// the value a rule judges is the value a server runs:
//
//   - a key given twice, by the same spelling, by an escape (`p\u0061th`), or
//     by letters of another case (some servers match keys without regard to
//     case, as Go's own struct decoding does);
//   - a key that is not printable ASCII: it could be written in more than one
//     normalization form, and tools do not need such names;
//   - text that is not valid UTF-8, a lone surrogate escape or a NUL: decoders
//     replace, cut or reject these differently;
//   - nesting deep enough to stall a reader, or more than one value.
func checkArgs(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("the text is not valid UTF-8")
	}
	if err := checkEscapes(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var walk func(depth int) error
	walk = func(depth int) error {
		if depth > maxDepth {
			return fmt.Errorf("nested more than %d deep", maxDepth)
		}
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		if d == '[' {
			for dec.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			_, err := dec.Token()
			return err
		}
		seen := map[string]string{}
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := k.(string)
			if err := checkKey(key); err != nil {
				return err
			}
			folded := strings.ToLower(key)
			if first, dup := seen[folded]; dup {
				if first == key {
					return fmt.Errorf("the key %q is given twice", key)
				}
				return fmt.Errorf("the keys %q and %q differ only in case", first, key)
			}
			seen[folded] = key
			if err := walk(depth + 1); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("more than one JSON value")
	}
	return nil
}

func checkKey(key string) error {
	if key == "" {
		return errors.New("a key is empty")
	}
	for i := 0; i < len(key); i++ {
		if c := key[i]; c < 0x20 || c > 0x7e {
			return fmt.Errorf("the key %q has characters other than printable ASCII", key)
		}
	}
	return nil
}

// checkEscapes finds \u escapes that do not name a character: a lone
// surrogate, and NUL. Malformed text is left for the decoder to report.
func checkEscapes(raw []byte) error {
	in := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !in {
			in = c == '"'
			continue
		}
		switch c {
		case '"':
			in = false
		case '\\':
			i++
			if i >= len(raw) || raw[i] != 'u' {
				continue
			}
			r, ok := hex4(raw, i+1)
			if !ok {
				return nil
			}
			i += 4
			switch {
			case r == 0:
				return errors.New("a string holds a NUL character")
			case r >= 0xD800 && r < 0xDC00:
				lo, ok := uint16(0), false
				if i+6 < len(raw) && raw[i+1] == '\\' && raw[i+2] == 'u' {
					lo, ok = hex4(raw, i+3)
				}
				if !ok || lo < 0xDC00 || lo > 0xDFFF {
					return errors.New("a string holds half of a surrogate pair")
				}
				i += 6
			case r >= 0xDC00 && r <= 0xDFFF:
				return errors.New("a string holds half of a surrogate pair")
			}
		}
	}
	return nil
}

func hex4(b []byte, at int) (uint16, bool) {
	if at+4 > len(b) {
		return 0, false
	}
	var v uint16
	for _, c := range b[at : at+4] {
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | uint16(c-'0')
		case c >= 'a' && c <= 'f':
			v = v<<4 | uint16(c-'a'+10)
		case c >= 'A' && c <= 'F':
			v = v<<4 | uint16(c-'A'+10)
		default:
			return 0, false
		}
	}
	return v, true
}

// numbers turns JSON numbers into what the data plane's rules make of them:
// whole ones are ints, the rest doubles.
func numbers(v any) any {
	switch t := v.(type) {
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return i
		}
		f, _ := t.Float64()
		return f
	case map[string]any:
		for k, x := range t {
			t[k] = numbers(x)
		}
		return t
	case []any:
		for i, x := range t {
			t[i] = numbers(x)
		}
		return t
	}
	return v
}
