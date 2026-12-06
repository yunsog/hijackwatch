#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# tools/upgrade.sh : 무중단 판 올리기 (docs/install.md 10). 해태 tools/upgrade.sh 와 같은 순서 :
#   시험 -> 정적 빌드 -> sudo install -> SIGUSR2 (같은 pid 가 새 파일을 exec, 봉수대 스트림 / HTTP 소켓 그대로) -> 기록의 resumed / 그만둠 을 기다림
# -n = 시험 건너뜀. 설정 / 틀 파일은 따로 설치 (새 판이 설정을 처음부터 다시 읽음).
# 지금 도는 판에 이 기능이 없으면 (11-25 전 판) SIGUSR2 에 끝나 버림 = 그때는 sudo systemctl restart hijackwatch
set -euo pipefail
cd "$(dirname "$0")/.."
[ "${1:-}" = "-n" ] || go test ./...
CGO_ENABLED=0 go build -o hijackwatch .
./hijackwatch -c /etc/hijackwatch/hijackwatch.conf -handover-check
since=$(date '+%Y-%m-%d %H:%M:%S')
sudo install -m 755 hijackwatch /usr/local/bin/hijackwatch
sudo systemctl kill -s USR2 --kill-whom=main hijackwatch
echo "SIGUSR2 보냄 : 기록을 기다림 (최대 5 분)"
for i in $(seq 1 300); do
	out=$(journalctl -u hijackwatch --since "$since" --no-pager 2>/dev/null | grep -E 'handover : (resumed|그만둠)' || true)
	if [ -n "$out" ]; then
		echo "$out"
		echo "$out" | grep -q resumed && exit 0 || exit 1
	fi
	sleep 1
done
echo "5 분 안에 기록 없음 : journalctl -u hijackwatch 확인"
exit 1
