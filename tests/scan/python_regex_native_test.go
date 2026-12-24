//go:build !coreonly && cgo

package scout_test

import (
	"slices"
	"testing"
)

func TestDecimalCommandCapture(t *testing.T) {
	scanner := nativeScanner(t)
	for _, tc := range []struct {
		setup, expression string
		operand           bool
	}{
		{"", `re.search(r"/(\d+)/", text).group(1)`, true},
		{"", `re.search(r"/(\d+)/", text).group(0)`, false},
		{"", `re.match(r"(key)-([0-9]{2,5})", text).group(2)`, true},
		{"", `re.match(r"(key)-([0-9]{2,5})", text).group(1)`, false},
		{"", `re.fullmatch(r"(-?\d+)", text).group(1)`, false},
		{"", `re.search(r"(\d+|--all)", text).group(1)`, false},
		{"", `re.search(r"(\d+)?", text).group(1)`, false},
		{"", `re.search(r"(\d+)", text).group(index)`, false},
		{"", `re.search(pattern, text).group(1)`, false},
		{`from re import search as find`, `find(r"(\d+)", text).group(1)`, true},
		{`import re as rx`, `rx.compile(r"(\d+)").search(text).group(1)`, true},
		{`re=custom`, `re.search(r"(\d+)", text).group(1)`, false},
		{`re.__dict__["search"]=custom`, `re.search(r"(\d+)", text).group(1)`, false},
		{`re._compile=custom`, `re.search(r"(\d+)", text).group(1)`, false},
		{`@external.decorator
def helper(x): return None
helper(re)`, `re.search(r"(\d+)", text).group(1)`, false},
		{`patcher(re)`, `re.search(r"(\d+)", text).group(1)`, false},
		{`re.search.__code__=replacement.__code__`, `re.search(r"(\d+)", text).group(1)`, false},
		{`re.search.__defaults__=(flags,)`, `re.search(r"(\d+)", text).group(1)`, false},
		{`external([re])`, `re.search(r"(\d+)", text).group(1)`, false},
		{`external({"module":re})`, `re.search(r"(\d+)", text).group(1)`, false},
		{`external([re.search])`, `re.search(r"(\d+)", text).group(1)`, false},
		{`re.search=custom`, `re.search(r"(\d+)", text).group(1)`, false},
		{`alias=re;alias.search=custom`, `re.search(r"(\d+)", text).group(1)`, false},
		{`setattr(re,"search",custom)`, `re.search(r"(\d+)", text).group(1)`, false},
		{`import other as re`, `re.search(r"(\d+)", text).group(1)`, false},
		{`if flag: re=custom`, `re.search(r"(\d+)", text).group(1)`, false},
	} {
		src := "import subprocess, re\n" + tc.setup + "\nvalue=" + tc.expression + "\nsubprocess.run(['git','log',value])"
		a := scanNativeFiles(t, scanner, map[string]string{"app.py": src}).Targets[0].Analysis.Coverage.Assessment
		v := a.Python[0].Invocations[0]
		if !slices.Equal(v.UnknownPositions, []int{2}) || v.DynamicOperands != tc.operand || !v.Dynamic || !tc.operand && !slices.Equal(v.PossibleOptions, []int{2}) || tc.operand && len(v.PossibleOptions) != 0 {
			t.Errorf("%+v => %+v", tc, v)
		}
	}
}

func TestDecimalCommandCaptureHelpers(t *testing.T) {
	scanner := nativeScanner(t)
	for _, tc := range []struct {
		pattern, otherwise, guard string
		operand                   bool
	}{
		{`r"([0-9]+)"`, "None", "if code is None: return", true},
		{`r"([0-9]+)"`, "None", "", false},
		{`r"([0-9]+)"`, "None", "if code is None: print(code)", false},
		{`r"([0-9]+)"`, "None", "if code is None: code=external", false},
		{`r"([0-9]+)"`, "None", "if code is None:\n        try: return call()\n        except: code=other", false},
		{`r"([0-9]+)"`, "None", "if code is 0: return", false},
		{`r"([0-9]+)"`, "other", "if code is None: return", false},
		{`r"(.+)"`, "None", "if code is None: return", false},
		{`pattern`, "None", "if code is None: return", false},
	} {
		src := `import subprocess,re
def parse(x):
    for pattern in (r'item:(\d+)',` + tc.pattern + `):
        m=re.search(pattern,x)
        if m:
            return m.group(1)
    return ` + tc.otherwise + `
def launch(x):
    code=parse(x)
    ` + tc.guard + `
    subprocess.run(["git","log",code])
launch(data)
`
		a := scanNativeFiles(t, scanner, map[string]string{"app.py": src}).Targets[0].Analysis.Coverage.Assessment
		found := false
		for _, op := range a.Python {
			for _, v := range op.Invocations {
				if !v.Standalone {
					found = true
					if !slices.Equal(v.UnknownPositions, []int{2}) || v.DynamicOperands != tc.operand || !v.Dynamic || !tc.operand && !slices.Equal(v.PossibleOptions, []int{2}) || tc.operand && len(v.PossibleOptions) != 0 {
						t.Errorf("%+v => %+v", tc, v)
					}
				}
			}
		}
		if !found {
			t.Error(tc, a.Python)
		}
	}
}

func TestLocalRegexModuleDoesNotProveCommandOperand(t *testing.T) {
	files := map[string]string{
		"app.py": `import subprocess, re
arg = re.search(r"(\d+)", data).group(1)
subprocess.run(["git", "log",arg])`,
		"re.py": `def search(pattern,text):
    return other(text)
`,
	}
	a := scanNativeFiles(t, nativeScanner(t), files).Targets[0].Analysis.Coverage.Assessment
	v := a.Python[0].Invocations[0]
	if !slices.Equal(v.PossibleOptions, []int{2}) || v.DynamicOperands {
		t.Fatal(v)
	}
}

func TestDecoratedCommandFactsRemainUnknown(t *testing.T) {
	scanner := nativeScanner(t)
	for _, tc := range []struct {
		body, command string
		open          bool
	}{
		{`return r"(\d+)"`, `["git","log",re.search(source(),text).group(1)]`, false},
		{`return re.search(r"(\d+)",text).group(1)`, `["git","log",source()]`, false},
		{`return ["git","log",re.search(r"(\d+)",text).group(1)]`, `source()`, true},
	} {
		src := "import re,subprocess\n@wrap\ndef source():\n    " + tc.body + "\nsubprocess.run(" + tc.command + ")"
		a := scanNativeFiles(t, scanner, map[string]string{"app.py": src}).Targets[0].Analysis.Coverage.Assessment
		v := a.Python[0].Invocations[0]
		if !v.Dynamic || v.DynamicOperands || v.OpenTail != tc.open || !tc.open && !slices.Equal(v.PossibleOptions, []int{2}) {
			t.Error(tc, v)
		}
	}
}
