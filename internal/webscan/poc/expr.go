package poc

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// =============================================================================
// POC 表达式子集求值器（P8）
//
// 支持 fscan/xray/afrog 风格模板中常见表达式的子集，不依赖 CEL 引擎：
//   - 比较：response.status == 200 / != / > / >= / < / <=
//   - 字符串/字节包含：response.body.contains("x")、response.body.bcontains(b"x")
//   - 响应头、Content-Type 包含匹配
//   - 正则：response.body.bmatches("(?i)pattern")
//   - 变量：bytes(r1)；表达式内直接引用变量值
//   - 逻辑：&& || ! ( )
//   - xray/afrog 风格规则引用：r0() / r1()
//
// 不支持（安全降级为 false，避免误报）：
//   复杂 DSL、循环、网络回调等
// =============================================================================

// ExprEnv 表达式求值环境
type ExprEnv struct {
	Status      int
	Body        string
	BodyBytes   []byte
	Headers     string
	ContentType string
	Vars        map[string]string // set 变量（随机串等）
	RuleResults map[string]bool   // xray/afrog 风格 rN() 结果
}

// Evaluate 求值表达式，解析或运行失败时按未命中处理。
func Evaluate(expr string, env *ExprEnv) bool {
	matched, _ := EvaluateWithError(expr, env)
	return matched
}

// EvaluateWithError 求值表达式并保留不兼容原因，供模板审计和运行统计使用。
func EvaluateWithError(expr string, env *ExprEnv) (bool, error) {
	if strings.TrimSpace(expr) == "" {
		return false, fmt.Errorf("empty expression")
	}
	tokens, err := lexExpr(expr)
	if err != nil {
		return false, err
	}
	p := &exprParser{tokens: tokens}
	node, err := p.parse()
	if err != nil {
		return false, err
	}
	val, err := node.eval(env)
	if err != nil {
		return false, err
	}
	b, ok := val.(bool)
	if !ok {
		return false, fmt.Errorf("expression result is %T, want bool", val)
	}
	return b, nil
}

// =============================================================================
// 词法分析
// =============================================================================

type exprTokenKind int

const (
	tokEOF exprTokenKind = iota
	tokIdent
	tokNumber
	tokString // "..." 或 b"..."
	tokOp     // == != > >= < <= && || ! ( )
	tokDot
	tokLParen
	tokRParen
)

type exprToken struct {
	kind exprTokenKind
	text string
	raw  []byte // bytes 字面量内容
}

type exprLexer struct {
	input string
	pos   int
}

func lexExpr(input string) ([]exprToken, error) {
	l := &exprLexer{input: input}
	var tokens []exprToken
	for {
		tok, err := l.next()
		if err != nil {
			return nil, err
		}
		if tok.kind == tokEOF {
			tokens = append(tokens, tok)
			return tokens, nil
		}
		tokens = append(tokens, tok)
	}
}

func (l *exprLexer) next() (exprToken, error) {
	for l.pos < len(l.input) {
		c := l.input[l.pos]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			l.pos++
			continue
		}
		break
	}
	if l.pos >= len(l.input) {
		return exprToken{kind: tokEOF}, nil
	}

	start := l.pos
	c := l.input[l.pos]

	// 字符串或 bytes 字面量
	if c == '"' || c == '\'' {
		return l.lexString(c)
	}
	if c == 'b' && l.pos+1 < len(l.input) && (l.input[l.pos+1] == '"' || l.input[l.pos+1] == '\'') {
		quote := l.input[l.pos+1]
		l.pos++
		tok, err := l.lexString(quote)
		if err != nil {
			return tok, err
		}
		tok.raw = []byte(tok.text)
		return tok, nil
	}

	// 两字符操作符
	if two := l.twoCharOp(); two != "" {
		return exprToken{kind: tokOp, text: two}, nil
	}
	switch c {
	case '!', '=', '>', '<':
		l.pos++
		return exprToken{kind: tokOp, text: string(c)}, nil
	case '(':
		l.pos++
		return exprToken{kind: tokLParen, text: "("}, nil
	case ')':
		l.pos++
		return exprToken{kind: tokRParen, text: ")"}, nil
	case '.':
		l.pos++
		return exprToken{kind: tokDot, text: "."}, nil
	}

	// 数字
	if c >= '0' && c <= '9' {
		for l.pos < len(l.input) && l.input[l.pos] >= '0' && l.input[l.pos] <= '9' {
			l.pos++
		}
		return exprToken{kind: tokNumber, text: l.input[start:l.pos]}, nil
	}

	// 标识符（含下划线）
	if isExprIdentChar(c) {
		for l.pos < len(l.input) && isExprIdentChar(l.input[l.pos]) {
			l.pos++
		}
		return exprToken{kind: tokIdent, text: l.input[start:l.pos]}, nil
	}

	return exprToken{}, fmt.Errorf("unexpected char %q at %d", string(c), l.pos)
}

func (l *exprLexer) lexString(quote byte) (exprToken, error) {
	l.pos++ // 跳过开引号
	var b strings.Builder
	for l.pos < len(l.input) {
		c := l.input[l.pos]
		if c == '\\' && l.pos+1 < len(l.input) {
			next := l.input[l.pos+1]
			switch next {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '\\':
				b.WriteByte('\\')
			case '"':
				b.WriteByte('"')
			case '\'':
				b.WriteByte('\'')
			default:
				b.WriteByte(next)
			}
			l.pos += 2
			continue
		}
		if c == quote {
			l.pos++
			return exprToken{kind: tokString, text: b.String()}, nil
		}
		b.WriteByte(c)
		l.pos++
	}
	return exprToken{}, fmt.Errorf("unterminated string literal")
}

func (l *exprLexer) twoCharOp() string {
	if l.pos+1 < len(l.input) {
		two := l.input[l.pos : l.pos+2]
		switch two {
		case "==", "!=", ">=", "<=", "&&", "||":
			l.pos += 2
			return two
		}
	}
	return ""
}

func isExprIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

// =============================================================================
// 语法分析（递归下降，token 切片）
// =============================================================================

type exprNode interface {
	eval(env *ExprEnv) (any, error)
}

type exprBinary struct {
	op          string
	left, right exprNode
}

func (n *exprBinary) eval(env *ExprEnv) (any, error) {
	switch n.op {
	case "&&", "||":
		lv, err := n.left.eval(env)
		if err != nil {
			return nil, err
		}
		rv, err := n.right.eval(env)
		if err != nil {
			return nil, err
		}
		lb, ok1 := lv.(bool)
		rb, ok2 := rv.(bool)
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("%s operands must be bool", n.op)
		}
		if n.op == "&&" {
			return lb && rb, nil
		}
		return lb || rb, nil
	default:
		lv, err := n.left.eval(env)
		if err != nil {
			return nil, err
		}
		rv, err := n.right.eval(env)
		if err != nil {
			return nil, err
		}
		return compareValues(n.op, lv, rv), nil
	}
}

type exprNot struct {
	child exprNode
}

func (n *exprNot) eval(env *ExprEnv) (any, error) {
	v, err := n.child.eval(env)
	if err != nil {
		return nil, err
	}
	b, ok := v.(bool)
	if !ok {
		return nil, fmt.Errorf("! operand must be bool")
	}
	return !b, nil
}

type exprTerm struct {
	value any // int64 / string / []byte
}

func (n *exprTerm) eval(_ *ExprEnv) (any, error) { return n.value, nil }

// exprPath 表示 response.status / response.body.bcontains(b"...") / bytes(r1) / r0() / 变量
type exprPath struct {
	base    string   // response / bytes / 变量名
	method  string   // 方法名或字段名
	arg     exprNode // 方法参数（字面量或 bytes(r1) 表达式）
	ruleRef string   // rN() 规则引用
	field   string   // response 的字段名（status/body/headers/content_type）
}

func (n *exprPath) eval(env *ExprEnv) (any, error) {
	if n.ruleRef != "" {
		if env != nil && env.RuleResults != nil {
			if v, ok := env.RuleResults[n.ruleRef]; ok {
				return v, nil
			}
		}
		return false, nil
	}

	switch n.base {
	case "response":
		return n.evalResponse(env)
	case "bytes":
		if env != nil && env.Vars != nil {
			if v, ok := env.Vars[n.method]; ok {
				return []byte(v), nil
			}
		}
		return []byte{}, nil
	default:
		// 纯变量引用（fscan 表达式中直接使用 r1）
		if env != nil && env.Vars != nil {
			if v, ok := env.Vars[n.base]; ok {
				return v, nil
			}
		}
		return "", nil
	}
}

func (n *exprPath) evalResponse(env *ExprEnv) (any, error) {
	field := strings.ToLower(n.field)

	// 方法调用
	switch strings.ToLower(n.method) {
	case "contains", "icontains":
		target := responseFieldString(env, field)
		if target == "" {
			return false, nil
		}
		argStr, err := exprArgString(n.arg, env)
		if err != nil {
			return false, nil
		}
		return strings.Contains(strings.ToLower(target), strings.ToLower(argStr)), nil
	case "bcontains", "ibcontains":
		needle, err := exprArgBytes(n.arg, env)
		if err != nil || needle == nil {
			return false, nil
		}
		if strings.EqualFold(n.method, "ibcontains") {
			return strings.Contains(strings.ToLower(string(responseFieldBytes(env, field))), strings.ToLower(string(needle))), nil
		}
		return containsBytes(responseFieldBytes(env, field), needle), nil
	case "bmatches":
		pattern, err := exprArgString(n.arg, env)
		if err != nil {
			return false, nil
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return false, nil
		}
		return re.Match(responseFieldBytes(env, field)), nil
	case "":
		// 裸字段取值
		switch field {
		case "status":
			return int64(env.Status), nil
		case "body":
			return env.Body, nil
		case "headers", "header":
			return env.Headers, nil
		case "content_type", "content-type", "contenttype":
			return env.ContentType, nil
		default:
			return "", fmt.Errorf("unknown response field %q", n.field)
		}
	default:
		return nil, fmt.Errorf("unsupported response method %q", n.method)
	}
}

// exprArgString 将方法参数求值为字符串
func exprArgString(arg exprNode, env *ExprEnv) (string, error) {
	if arg == nil {
		return "", nil
	}
	v, err := arg.eval(env)
	if err != nil {
		return "", err
	}
	s, _ := toString(v)
	return s, nil
}

// exprArgBytes 将方法参数求值为字节
func exprArgBytes(arg exprNode, env *ExprEnv) ([]byte, error) {
	if arg == nil {
		return nil, nil
	}
	v, err := arg.eval(env)
	if err != nil {
		return nil, err
	}
	switch val := v.(type) {
	case []byte:
		return val, nil
	case string:
		return []byte(val), nil
	default:
		return nil, nil
	}
}

func responseFieldString(env *ExprEnv, field string) string {
	switch field {
	case "body":
		return env.Body
	case "headers", "header":
		return env.Headers
	case "content_type", "content-type", "contenttype":
		return env.ContentType
	default:
		return ""
	}
}

func responseFieldBytes(env *ExprEnv, field string) []byte {
	switch field {
	case "body":
		if len(env.BodyBytes) > 0 {
			return env.BodyBytes
		}
		return []byte(env.Body)
	case "headers", "header":
		return []byte(env.Headers)
	case "content_type", "content-type", "contenttype":
		return []byte(env.ContentType)
	default:
		return nil
	}
}

func containsBytes(haystack, needle []byte) bool {
	if len(needle) == 0 {
		return false
	}
	return strings.Contains(string(haystack), string(needle))
}

func compareValues(op string, lv, rv any) bool {
	li, lok := toInt64(lv)
	ri, rok := toInt64(rv)
	if lok && rok {
		switch op {
		case "==":
			return li == ri
		case "!=":
			return li != ri
		case ">":
			return li > ri
		case ">=":
			return li >= ri
		case "<":
			return li < ri
		case "<=":
			return li <= ri
		}
	}
	ls, lstr := toString(lv)
	rs, rstr := toString(rv)
	if lstr && rstr {
		switch op {
		case "==":
			return ls == rs
		case "!=":
			return ls != rs
		}
	}
	return false
}

func toInt64(v any) (int64, bool) {
	switch val := v.(type) {
	case int64:
		return val, true
	case int:
		return int64(val), true
	case float64:
		return int64(val), true
	default:
		return 0, false
	}
}

func toString(v any) (string, bool) {
	switch val := v.(type) {
	case string:
		return val, true
	case []byte:
		return string(val), true
	default:
		return "", false
	}
}

type exprParser struct {
	tokens []exprToken
	pos    int
}

func (p *exprParser) peek() exprToken {
	if p.pos >= len(p.tokens) {
		return exprToken{kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *exprParser) advance() exprToken {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

func (p *exprParser) parse() (exprNode, error) {
	node, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tokEOF {
		return nil, fmt.Errorf("unexpected token %q", p.peek().text)
	}
	return node, nil
}

func (p *exprParser) parseOr() (exprNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokOp && p.peek().text == "||" {
		op := p.advance().text
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &exprBinary{op: op, left: left, right: right}
	}
	return left, nil
}

func (p *exprParser) parseAnd() (exprNode, error) {
	left, err := p.parseComparison()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokOp && p.peek().text == "&&" {
		op := p.advance().text
		right, err := p.parseComparison()
		if err != nil {
			return nil, err
		}
		left = &exprBinary{op: op, left: left, right: right}
	}
	return left, nil
}

// parseComparison 处理 == != > >= < <= 比较（最高优先级的二元运算）
func (p *exprParser) parseComparison() (exprNode, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	if p.peek().kind == tokOp {
		switch p.peek().text {
		case "==", "!=", ">", ">=", "<", "<=":
			op := p.advance().text
			right, err := p.parseUnary()
			if err != nil {
				return nil, err
			}
			return &exprBinary{op: op, left: left, right: right}, nil
		}
	}
	return left, nil
}

func (p *exprParser) parseUnary() (exprNode, error) {
	if p.peek().kind == tokOp && p.peek().text == "!" {
		p.advance()
		child, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &exprNot{child: child}, nil
	}
	return p.parsePrimary()
}

func (p *exprParser) parsePrimary() (exprNode, error) {
	tok := p.peek()
	switch tok.kind {
	case tokLParen:
		p.advance()
		node, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tokRParen {
			return nil, fmt.Errorf("expected )")
		}
		p.advance()
		return node, nil
	case tokNumber:
		p.advance()
		n, err := strconv.ParseInt(tok.text, 10, 64)
		if err != nil {
			return nil, err
		}
		return &exprTerm{value: n}, nil
	case tokString:
		p.advance()
		var value any = tok.text
		if tok.raw != nil {
			value = tok.raw
		}
		return &exprTerm{value: value}, nil
	case tokIdent:
		return p.parsePath()
	default:
		return nil, fmt.Errorf("unexpected token %q", tok.text)
	}
}

// parsePath 解析 response.status / response.body.bcontains(...) / bytes(r1) / r0() / 变量名
func (p *exprParser) parsePath() (exprNode, error) {
	first := p.advance().text

	// rN() 形式（xray/afrog 规则引用）
	if p.peek().kind == tokLParen && looksLikeRuleRef(first) {
		p.advance()
		if p.peek().kind != tokRParen {
			return nil, fmt.Errorf("expected ) after rule ref")
		}
		p.advance()
		return &exprPath{ruleRef: first}, nil
	}

	// bytes(r1) 函数调用
	if p.peek().kind == tokLParen {
		p.advance()
		if p.peek().kind != tokIdent {
			return nil, fmt.Errorf("expected identifier argument")
		}
		arg := p.advance().text
		if p.peek().kind != tokRParen {
			return nil, fmt.Errorf("expected ) after argument")
		}
		p.advance()
		return &exprPath{base: first, method: arg}, nil
	}

	// 点路径：response . field ( . method ( arg ) )?
	parts := []string{first}
	for p.peek().kind == tokDot {
		p.advance()
		if p.peek().kind != tokIdent {
			return nil, fmt.Errorf("expected field after .")
		}
		parts = append(parts, p.advance().text)
	}

	// 纯变量引用
	if len(parts) == 1 {
		return &exprPath{base: parts[0]}, nil
	}

	// response.field 或 response.field.method(arg)
	if parts[0] == "response" {
		node := &exprPath{base: "response", field: parts[1]}
		if len(parts) >= 3 {
			node.method = parts[2]
			if p.peek().kind == tokLParen {
				p.advance()
				arg, err := p.parseCallArg()
				if err != nil {
					return nil, err
				}
				node.arg = arg
				if p.peek().kind != tokRParen {
					return nil, fmt.Errorf("expected ) after call argument")
				}
				p.advance()
			}
		}
		return node, nil
	}

	// 未知多段路径直接按首段变量处理
	return &exprPath{base: parts[0]}, nil
}

func (p *exprParser) parseCallArg() (exprNode, error) {
	tok := p.peek()
	switch tok.kind {
	case tokString:
		p.advance()
		if tok.raw != nil {
			return &exprTerm{value: tok.raw}, nil
		}
		return &exprTerm{value: tok.text}, nil
	case tokIdent:
		// bytes(r1) 嵌套调用
		if strings.EqualFold(tok.text, "bytes") {
			p.advance()
			if p.peek().kind != tokLParen {
				return nil, fmt.Errorf("expected ( after bytes")
			}
			p.advance()
			if p.peek().kind != tokIdent {
				return nil, fmt.Errorf("expected variable inside bytes()")
			}
			name := p.advance().text
			if p.peek().kind != tokRParen {
				return nil, fmt.Errorf("expected ) after bytes arg")
			}
			p.advance()
			return &exprPath{base: "bytes", method: name}, nil
		}
		p.advance()
		return &exprTerm{value: tok.text}, nil
	case tokNumber:
		p.advance()
		n, err := strconv.ParseInt(tok.text, 10, 64)
		if err != nil {
			return nil, err
		}
		return &exprTerm{value: n}, nil
	default:
		return nil, fmt.Errorf("unsupported call argument %q", tok.text)
	}
}

func looksLikeRuleRef(name string) bool {
	if len(name) < 2 || name[0] != 'r' {
		return false
	}
	for i := 1; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return true
}
