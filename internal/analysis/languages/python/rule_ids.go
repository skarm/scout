package python

// HookShellCommandRule identifies subprocess calls with shell command evidence.
const HookShellCommandRule = rulePrefixPython + ruleAST4

// Stable check identities shared by metadata, dispatch and evidence emission.
const (
	rulePrefixPython = "PY-"
	ruleAST1         = "AST1"
	ruleAST10        = "AST10"
	ruleAST11        = "AST11"
	ruleAST2         = "AST2"
	ruleAST3         = "AST3"
	ruleAST4         = "AST4"
	ruleAST5         = "AST5"
	ruleAST6         = "AST6"
	ruleAST7         = "AST7"
	ruleAST8         = "AST8"
	ruleAST9         = "AST9"
	ruleE1           = "E1"
	ruleOH1          = "OH1"
	ruleTM1          = "TM1"
	ruleTT1          = "TT1"
	ruleTT2          = "TT2"
	ruleTT3          = "TT3"
	ruleTT4          = "TT4"
	ruleTT5          = "TT5"
	ruleTT6          = "TT6"
)
