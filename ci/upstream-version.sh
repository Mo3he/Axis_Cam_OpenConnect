#!/usr/bin/env sh
# Resolve the newest OpenConnect release to package.
#
# OpenConnect lives on GitLab and publishes no GitHub releases. Release tags
# look like v9.21; the tarball on infradead.org can trail the tag briefly, so
# only report a version whose tarball is already downloadable. Only a clear "not
# found" (404) passes over a version: the server sometimes fails to answer, and
# taking the next one then would package an older OpenConnect.
set -eu

TAGS=$(curl -fsS 'https://gitlab.com/api/v4/projects/openconnect%2Fopenconnect/repository/tags?per_page=100' |
	grep -o '"name":"v[0-9]*\.[0-9]*"' | sed -E 's/^"name":"v([0-9.]+)"$/\1/' | sort -rV)

for version in $TAGS; do
	url="https://www.infradead.org/openconnect/download/openconnect-$version.tar.gz"
	code=$(curl -sI -m 20 --retry 5 --retry-delay 2 --retry-all-errors -o /dev/null -w '%{http_code}' "$url") || true
	case $code in
	200)
		printf '%s\n' "$version"
		exit 0
		;;
	404) ;;
	*)
		echo "no clear answer for $url ($code)" >&2
		exit 1
		;;
	esac
done

echo 'no downloadable OpenConnect release found' >&2
exit 1
