package poc

import "testing"

func evalExpr(expr string, env *ExprEnv) bool {
	return Evaluate(expr, env)
}

func TestExprStatusComparisons(t *testing.T) {
	env := &ExprEnv{Status: 200, Body: "<html>Druid Stat Index</html>", ContentType: "application/json"}
	cases := []struct {
		expr string
		want bool
	}{
		{"response.status == 200", true},
		{"response.status == 404", false},
		{"response.status != 404", true},
		{"response.status >= 200 && response.status < 300", true},
		{"response.status >= 300", false},
		{"response.status > 199 && response.status <= 299", true},
		{"response.status == 200 && response.body.bcontains(b\"Druid\")", true},
		{"response.body.bcontains(b\"not-there\")", false},
		{"response.body.ibcontains(b\"druid stat\")", true},
		{"response.body.contains(\"Druid\")", true},
		{"response.body.bcontains(b\"Druid\") && response.content_type.contains(\"json\")", true},
		{"!(response.status == 200)", false},
		{"!response.status == 404", false}, // 语义非法：! 应用于非 bool，求值返回 false 不崩溃
		{"response.status == 200 || response.status == 404", true},
		{"response.status == 500 || response.status == 404", false},
	}
	for _, c := range cases {
		got := evalExpr(c.expr, env)
		if got != c.want {
			t.Errorf("expr %q = %v, want %v", c.expr, got, c.want)
		}
	}
}

func TestExprHeadersAndBytesVar(t *testing.T) {
	env := &ExprEnv{
		Status:      201,
		Body:        "ok value=abc123xyz",
		Headers:     "Server: nginx\nSet-Cookie: sess=1",
		ContentType: "text/plain",
		Vars:        map[string]string{"r1": "abc123xyz"},
	}
	cases := []struct {
		expr string
		want bool
	}{
		{"response.body.bcontains(bytes(r1))", true},
		{"response.body.bcontains(bytes(r2))", false},
		{"response.headers.contains(\"nginx\")", true},
		{"response.headers.contains(\"apache\")", false},
		{"response.status == 201 && response.body.bcontains(bytes(r1))", true},
	}
	for _, c := range cases {
		got := evalExpr(c.expr, env)
		if got != c.want {
			t.Errorf("expr %q = %v, want %v", c.expr, got, c.want)
		}
	}
}

func TestExprRuleRefs(t *testing.T) {
	env := &ExprEnv{
		Status:      200,
		Body:        "x",
		RuleResults: map[string]bool{"r0": true, "r1": false},
	}
	cases := []struct {
		expr string
		want bool
	}{
		{"r0()", true},
		{"r1()", false},
		{"r0() && r1()", false},
		{"r0() || r1()", true},
		{"r0() && (r1() || r0())", true},
		{"r2()", false}, // 未执行的规则引用为 false
	}
	for _, c := range cases {
		got := evalExpr(c.expr, env)
		if got != c.want {
			t.Errorf("expr %q = %v, want %v", c.expr, got, c.want)
		}
	}
}

func TestExprMalformedReturnsFalse(t *testing.T) {
	env := &ExprEnv{Status: 200, Body: "x"}
	bad := []string{
		"",
		"response.status ==",
		"(response.status == 200",
		"response.status == abc",
		"response..status",
	}
	for _, expr := range bad {
		if evalExpr(expr, env) {
			t.Errorf("malformed expr %q should evaluate to false", expr)
		}
	}
}

func TestExprBodyRegexMatch(t *testing.T) {
	env := &ExprEnv{Status: 200, Body: "<title>My Portal</title>"}
	if !evalExpr(`response.body.bmatches("<title>[^<]*Portal</title>")`, env) {
		t.Error("regex should match")
	}
	if evalExpr(`response.body.bmatches("<title>Nope</title>")`, env) {
		t.Error("regex should not match")
	}
}
