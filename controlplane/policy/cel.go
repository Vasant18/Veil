package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
)

// Functions the data plane's CEL evaluator has. A rule that calls anything
// else would fail there on every call, and a failing deny rule blocks: it is
// refused here instead.
var functions = map[string]bool{
	"contains": true, "size": true, "startsWith": true, "endsWith": true, "matches": true,
	"string": true, "bytes": true, "double": true, "int": true, "uint": true,
	"duration": true, "timestamp": true,
	"getFullYear": true, "getMonth": true, "getDayOfYear": true, "getDayOfMonth": true, "getDate": true,
	"getDayOfWeek": true, "getHours": true, "getMinutes": true, "getSeconds": true, "getMilliseconds": true,
}

// Macros the data plane has, by name and number of arguments, the target
// included for the method-style ones.
var macros = map[string]int{"has": 1, "all": 3, "exists": 3, "exists_one": 3, "map": 3, "filter": 3}

var env = func() *cel.Env {
	e, err := cel.NewEnv(
		cel.Variable("server", cel.StringType),
		cel.Variable("tool", cel.StringType),
		cel.Variable("args", cel.MapType(cel.StringType, cel.DynType)),
		cel.EnableMacroCallTracking(),
	)
	if err != nil {
		panic(err)
	}
	return e
}()

// Program is a compiled rule.
type Program struct{ prg cel.Program }

// Compile checks a rule the way the data plane will run it: it must parse,
// give true or false, and call only what the data plane has.
func Compile(rule string) (*Program, error) {
	if strings.TrimSpace(rule) == "" {
		return nil, fmt.Errorf("the rule is empty")
	}
	checked, iss := env.Compile(rule)
	if iss.Err() != nil {
		return nil, iss.Err()
	}
	if !checked.OutputType().IsExactType(types.BoolType) {
		return nil, fmt.Errorf("gives %s, not true or false: compare it, as in `... == true`", checked.OutputType())
	}
	if bad := unsupported(checked.NativeRep()); len(bad) > 0 {
		return nil, fmt.Errorf("the data plane cannot run %s", strings.Join(bad, ", "))
	}
	prg, err := env.Program(checked)
	if err != nil {
		return nil, err
	}
	return &Program{prg}, nil
}

// Unsupported lists what an expression calls that the data plane's CEL
// evaluator does not have. Other rule languages in VEIL use the same limit.
func Unsupported(checked *cel.Ast) []string { return unsupported(checked.NativeRep()) }

func unsupported(a *ast.AST) []string {
	bad := map[string]bool{}
	ast.PreOrderVisit(a.Expr(), ast.NewExprVisitor(func(e ast.Expr) {
		if e.Kind() != ast.CallKind {
			return
		}
		name := e.AsCall().FunctionName()
		// Operators: `_==_`, `!_`, `@in`, the ternary, indexing.
		if strings.HasPrefix(name, "_") || strings.HasPrefix(name, "@") || strings.HasSuffix(name, "_") {
			return
		}
		if !functions[name] {
			bad[name+"()"] = true
		}
	}))
	for _, call := range a.SourceInfo().MacroCalls() {
		if call.Kind() != ast.CallKind {
			continue
		}
		c := call.AsCall()
		n := len(c.Args())
		if c.IsMemberFunction() {
			n++
		}
		if want, ok := macros[c.FunctionName()]; !ok || want != n {
			bad[fmt.Sprintf("%s() with %d arguments", c.FunctionName(), n)] = true
		}
	}
	out := make([]string, 0, len(bad))
	for b := range bad {
		out = append(out, b)
	}
	sort.Strings(out)
	return out
}

// Eval runs a rule on one call. args is the call's arguments as JSON.
func (p *Program) Eval(server, tool string, args []byte) (bool, error) {
	var a any = map[string]any{}
	if len(bytes.TrimSpace(args)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(args))
		dec.UseNumber()
		if err := dec.Decode(&a); err != nil {
			return false, fmt.Errorf("arguments: %w", err)
		}
	}
	out, _, err := p.prg.Eval(map[string]any{"server": server, "tool": tool, "args": numbers(a)})
	if err != nil {
		return false, err
	}
	b, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("gave %v, not true or false", out)
	}
	return b, nil
}

// numbers turns JSON numbers into what the data plane makes of them: whole
// ones are ints, the rest doubles. Without it `string(args.n)` would differ.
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
