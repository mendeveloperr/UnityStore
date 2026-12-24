set -eu
dir=$(mktemp -d)
base=/usr
if [ "$(uname)" = Darwin ]; then base=$(brew --prefix openssl@3); fi
export PATH="$base/bin:$PATH"
cc -Wall -Werror -I"$base/include" -IUnityStore Tests/sign.c UnityStore/UnitySigner.c -L"$base/lib" -lcrypto -o "$dir/test"
cd "$dir"
for id in a b; do
 openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=test$id" -keyout "$id.key" -out "$id.pem" 2>/dev/null
 openssl x509 -in "$id.pem" -outform DER -out "$id.der"
done
for password in "" " pass word " "тест🔑"; do
 openssl pkcs12 -export -in a.pem -inkey a.key -out a.p12 -passout "pass:$password"
 ./test a.p12 a.der "$password" 1
 ./test a.p12 b.der "$password" -4
 ./test a.p12 a.der wrong -2
done
openssl pkcs12 -export -legacy -in a.pem -inkey a.key -out old.p12 -passout pass:test
./test old.p12 a.der test 1
openssl pkcs12 -export -in a.pem -nokeys -out nokey.p12 -passout pass:test
./test nokey.p12 a.der test -3
./test a.pem a.der "" -1
echo "Signing fixtures OK"
