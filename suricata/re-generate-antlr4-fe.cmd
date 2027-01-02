:: using antlr4-tool to generate parser
del /Q /S .\rule\parser

..\yak\antlr4util\antlr4.bat -Dlanguage=Go .\SuricataRuleLexer.g4 .\SuricataRuleParser.g4 -o rule\parser -no-listener -no-visitor
