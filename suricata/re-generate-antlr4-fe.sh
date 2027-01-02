#!/bin/sh

rm -f ./rule/parser/*.tokens
rm -f ./rule/parser/*.interp

../yak/antlr4util/antlr4 -Dlanguage=Go ./SuricataRuleLexer.g4 ./SuricataRuleParser.g4 -o rule/parser -no-listener -no-visitor
