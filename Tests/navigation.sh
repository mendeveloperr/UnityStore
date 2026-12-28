set -eu
{
 echo 'import Foundation'
 sed -n '/^enum OneTimeCode {/,/^}/p' UnityStore/Store.swift
 cat <<'SWIFT'
precondition(OneTimeCode.parse("  1234ABcdef09\n") == "1234abcdef09")
precondition(OneTimeCode.parse("Код: ABCDEF123456. Срок 5 минут") == "abcdef123456")
precondition(OneTimeCode.parse("1234abcdef091") == nil)
precondition(OneTimeCode.parse("") == nil)
precondition(OneTimeCode.parse("12-34") == nil)
print("Telegram login input OK")
SWIFT
} | swift -
