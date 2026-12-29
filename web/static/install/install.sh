#!/bin/sh
# Installs the Xipher command line into ~/.xipher/bin, or into $XIPHER_INSTALL/bin.
#
#   curl -fsSL https://xipher.org/install/install.sh | sh
#   curl -fsSL https://xipher.org/install/install.sh | sh -s v1.2.3

set -eu

releases="https://github.com/shibme/xipher/releases"

fail() {
	echo "Error: $1" >&2
	exit 1
}

has() {
	command -v "$1" >/dev/null 2>&1
}

# Which program this computer needs, such as linux_arm64
find_target() {
	system="$(uname -s)"
	machine="$(uname -m)"
	case "$system" in
	Darwin) os="darwin" ;;
	Linux) os="linux" ;;
	MINGW* | MSYS* | CYGWIN*) os="windows" ;;
	*) fail "there is no program for $system. See $releases" ;;
	esac
	case "$machine" in
	x86_64 | amd64) arch="amd64" ;;
	aarch64 | arm64) arch="arm64" ;;
	armv7* | armv8l) arch="arm" ;;
	*) fail "there is no program for $system on $machine. With Rust, you can build it yourself: https://github.com/shibme/xipher" ;;
	esac
	# Terminals can run on another processor that the computer only imitates. The program doesn't have to.
	if [ "$os" = "darwin" ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = "1" ]; then
		arch="arm64"
	fi
	if [ "$os" = "windows" ]; then
		case "$system ${PROCESSOR_ARCHITEW6432:-} ${PROCESSOR_ARCHITECTURE:-}" in
		*ARM64*) arch="arm64" ;;
		esac
	fi
	echo "${os}_${arch}"
}

checksum_of() {
	if has sha256sum; then
		sha256sum "$1" | cut -d ' ' -f 1
	elif has shasum; then
		shasum -a 256 "$1" | cut -d ' ' -f 1
	elif has openssl; then
		openssl dgst -sha256 "$1" | sed 's/.* //'
	fi
}

# A download can break off or arrive damaged. Nobody should run such a program.
check() {
	if ! curl --fail --location --silent --output "$work/checksums" "$from/xipher_checksums.txt"; then
		echo "This version has no checksums, so the download is not checked."
		return
	fi
	expected="$(awk -v name="$archive" '$2 == name { print $1 }' "$work/checksums")"
	actual="$(checksum_of "$work/$archive")"
	if [ -z "$actual" ]; then
		echo "There is no sha256sum, shasum or openssl here, so the download is not checked."
	elif [ "$actual" != "$expected" ]; then
		fail "the download is damaged. Please try again."
	fi
}

unpack() {
	if has unzip; then
		unzip -q -o "$work/$archive" "$program" -d "$work"
	elif has 7z; then
		7z x -y -o"$work" "$work/$archive" "$program" >/dev/null
	else
		bsdtar -xf "$work/$archive" -C "$work" "$program"
	fi
}

# How to find the program without its whole path
explain_path() {
	case ":$PATH:" in
	*":$bin:"*)
		first="$(command -v xipher || true)"
		if [ "$first" != "$bin/xipher" ] && [ -n "$first" ]; then
			echo "There is also one at $first, and your shell finds that one first."
		else
			echo "See what it can do: xipher --help"
		fi
		return
		;;
	esac
	echo "Your shell doesn't look there yet. This changes it for every new terminal:"
	echo
	case "${SHELL:-}" in
	*/zsh) echo "  echo 'export PATH=\"$bin:\$PATH\"' >> ~/.zshrc" ;;
	*/fish) echo "  fish_add_path \"$bin\"" ;;
	*/bash) if [ "$(uname -s)" = "Darwin" ]; then
		echo "  echo 'export PATH=\"$bin:\$PATH\"' >> ~/.bash_profile"
	else
		echo "  echo 'export PATH=\"$bin:\$PATH\"' >> ~/.bashrc"
	fi ;;
	*) echo "  echo 'export PATH=\"$bin:\$PATH\"' >> ~/.profile" ;;
	esac
	echo
	echo "See what it can do: \"$bin/$program\" --help"
}

# Everything is in functions, so nothing happens before the whole script is here.
main() {
	has curl || fail "curl is missing"
	has unzip || has 7z || has bsdtar || fail "unzip is missing. Please install it, and try again."

	target="$(find_target)"
	archive="xipher_$target.zip"
	program="xipher"
	case "$target" in windows_*) program="xipher.exe" ;; esac
	version="${1:-latest}"
	case "$version" in
	latest) from="$releases/latest/download" ;;
	*) from="$releases/download/v${version#v}" ;;
	esac

	work="$(mktemp -d)"
	trap 'rm -rf "$work"' EXIT
	trap 'exit 1' HUP INT TERM

	echo "Downloading $from/$archive"
	curl --fail --location --progress-bar --output "$work/$archive" "$from/$archive" || fail "the download didn't work. Is there a version $version?"
	check
	unpack

	bin="${XIPHER_INSTALL:-$HOME/.xipher}/bin"
	mkdir -p "$bin"
	chmod +x "$work/$program"
	mv -f "$work/$program" "$bin/$program"

	echo "Installed Xipher$("$bin/$program" --version 2>/dev/null | sed -n 's/^Version *: */ /p') as $bin/$program"
	explain_path
}

main "$@"
