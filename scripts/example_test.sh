#!/usr/bin/env bash
set -u
cd "$(dirname "$0")/.."
PORT=${PORT:-5599}
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$T"' EXIT
SECRET="ТОП-СЕКРЕТНОЕ-СООБЩЕНИЕ-12345"

./server -p $PORT -v >"$T/server.log" 2>&1 &
sleep 0.5

PCAP=""
if command -v tcpdump >/dev/null && [ "$(id -u)" = 0 ]; then
  tcpdump -i lo -w "$T/cap.pcap" -U "tcp port $PORT" >/dev/null 2>&1 &
  PCAP=1; sleep 1
fi

mkfifo "$T/a.in" "$T/b.in"
./client 127.0.0.1 $PORT alice room1 <"$T/a.in" >"$T/a.out" 2>&1 &
./client 127.0.0.1 $PORT bob room1 <"$T/b.in" >"$T/b.out" 2>&1 &
exec 3>"$T/a.in" 4>"$T/b.in"
sleep 1
echo "$SECRET" >&3; sleep 0.3
echo "ответ от боба" >&4; sleep 0.3
echo "/fp" >&3; echo "/fp" >&4; sleep 0.3
echo "/quit" >&3; sleep 0.5
echo "/quit" >&4; sleep 0.5
exec 3>&- 4>&-
sleep 0.5
[ -n "$PCAP" ] && { sleep 1; pkill tcpdump; sleep 0.5; }

pass=0; fail=0
check() { if eval "$2"; then echo "[OK] $1"; pass=$((pass+1)); else echo "[FAIL] $1"; fail=$((fail+1)); fi; }

check "Боб получил сообщение Алисы" "grep -q '\[alice\] $SECRET' $T/b.out"
check "Алиса получила ответ Боба" "grep -q '\[bob\] ответ от боба' $T/a.out"
check "Отпечатки ключей совпадают" "[ \"\$(grep -o 'Отпечаток ключей: .*' $T/a.out | head -1)\" = \"\$(grep -o 'Отпечаток ключей: .*' $T/b.out | head -1)\" ]"
check "Сервер не видит открытого текста" "! grep -q '$SECRET' $T/server.log"
check "Сервер зафиксировал обмен ключами" "grep -q 'публичные ключи обменены' $T/server.log"
if [ -n "$PCAP" ]; then
  check "В pcap нет открытого текста" "! grep -a -q '$SECRET' $T/cap.pcap"
  check "В pcap есть кадры протокола EM" "grep -a -q 'EM' $T/cap.pcap"
else
  echo "[SKIP] проверка pcap (для этого нужен tcpdump и root)"
fi
echo "Итого: $pass OK, $fail FAIL"
if [ "$fail" -ne 0 ]; then
  echo "server.log"; cat "$T/server.log"; echo "a.out"; cat "$T/a.out"; echo "b.out"; cat "$T/b.out"
fi
[ "$fail" -eq 0 ]
