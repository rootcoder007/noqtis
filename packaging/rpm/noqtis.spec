# SPDX-License-Identifier: GPL-2.0-or-later
# Fedora, EPEL, openSUSE-style RPM.
Name:           noqtis
Version:        0.3.1
Release:        1%{?dist}
Summary:        Post-quantum signing, KEMs and sealed input records in C11
License:        GPL-2.0-or-later
URL:            https://github.com/rootcoder007/noqtis
# the release asset, not GitHub's tag archive, whose bytes GitHub may
# regenerate
Source0:        %{url}/releases/download/v%{version}/%{name}-%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  cmake
BuildRequires:  make
# RHEL 8 and 9 and their rebuilds: rpm 4.14 and 4.16 cannot read the
# post-quantum signatures, so a dnf plug-in checks repositories with noqtis
%if 0%{?rhel} && 0%{?rhel} < 10
%global nqdnf 1
BuildRequires:  python3-devel
%endif

%description
noqtis records the exact files a result came from and signs that record
with a post-quantum signature (ML-DSA, SLH-DSA, or a hybrid with
Ed25519), with an RFC 3161 timestamp when asked, so anyone can check
later that nothing changed. This package has the shared library.

%package        devel
Summary:        Header, pkg-config file and CMake package for %{name}
Requires:       %{name}%{?_isa} = %{version}-%{release}

%description    devel
The header, the pkg-config file and the CMake package config for building
against %{name}.

%if 0%{?nqdnf}
%package -n     python3-dnf-plugin-%{name}
Summary:        dnf plug-in that checks repositories signed with post-quantum keys
BuildArch:      noarch
Requires:       %{name} = %{version}-%{release}
Requires:       python3-dnf

%description -n python3-dnf-plugin-%{name}
rpm on this system cannot read version 6 OpenPGP signatures. For each
repository named in /etc/dnf/plugins/noqtis.conf, this plug-in has noqtis
check the signature of the repository's index and compares every package
with it; a repository or package that does not check out is refused.
%endif

%prep
%autosetup

%build
%cmake -DNQSHARED=ON -DNQWERROR=OFF
%cmake_build

%install
%cmake_install
%if 0%{?nqdnf}
install -Dpm 0644 packaging/dnf/noqtis.py %{buildroot}%{python3_sitelib}/dnf-plugins/noqtis.py
install -Dpm 0644 packaging/dnf/noqtis.conf %{buildroot}%{_sysconfdir}/dnf/plugins/noqtis.conf
%endif

%check
# riscv64 builds on COPR run under QEMU: sample the slowest vectors, as
# the emulated CI jobs do (every eighth SLH-DSA vector, no large-data
# hash tests); every other architecture runs them all
%ifarch riscv64
export NQSLSUB=8 NQFAST=1
%endif
# the matrix is CI's job; a package build proves the known answers match.
# The ctest wrapper in the cmake macros takes its arguments as a function,
# so pass it none: find the build tree by the file ctest itself needs.
for d in %{?_vpath_builddir} %{?__cmake_builddir} build .; do
  if [ -f "$d/CTestTestfile.cmake" ]; then cd "$d" && break; fi
done
ctest -R '^tself$' --output-on-failure

%postun
# noqtis apt hook install (an apt on this system) makes a link to the
# program and an apt.conf file naming it, owned by no package: on erase
# ($1 0) each goes, while still the hook's own (packaging/debian/noqtis.postrm)
if [ "$1" -eq 0 ]; then
  c=/etc/apt/apt.conf.d/50noqtis-gpgv
  l=/usr/lib/noqtis/apt-gpgv
  if [ -L "$l" ] && [ "$(readlink "$l")" = %{_bindir}/noqtis ]; then
    rm -f "$l"
    rmdir /usr/lib/noqtis 2>/dev/null || :
  fi
  # the conf only once no link is left: one that stays leads to another
  # noqtis (/usr/local/bin's), whose hook the conf still serves
  if [ ! -e "$l" ] && [ ! -L "$l" ] && [ -f "$c" ] && [ ! -L "$c" ] &&
    grep -qx 'APT::Key::GPGVCommand "/usr/lib/noqtis/apt-gpgv";' "$c" &&
    ! grep -v '^// ' "$c" |
    grep -qvx 'APT::Key::GPGVCommand "/usr/lib/noqtis/apt-gpgv";'; then
    rm -f "$c"
  fi
fi
exit 0

%files
%license LICENSE
%doc README.md
%{_libdir}/libnoqtis.so.0{,.*}
%{_libdir}/libnqd.so.0{,.*}
%{_bindir}/noqtis
%{_mandir}/man1/*
%{_mandir}/man7/*
%{_datadir}/bash-completion/completions/noqtis
# openSUSE wants every directory owned, and nothing it requires owns these two
%if 0%{?suse_version}
%dir %{_datadir}/zsh
%dir %{_datadir}/fish
%endif
%dir %{_datadir}/zsh/site-functions
%{_datadir}/zsh/site-functions/_noqtis
%dir %{_datadir}/fish/vendor_completions.d
%{_datadir}/fish/vendor_completions.d/noqtis.fish

%if 0%{?nqdnf}
%files -n python3-dnf-plugin-%{name}
%license LICENSE
%{python3_sitelib}/dnf-plugins/noqtis.py
%{python3_sitelib}/dnf-plugins/__pycache__/noqtis.*
%config(noreplace) %{_sysconfdir}/dnf/plugins/noqtis.conf
%endif

%files devel
%{_includedir}/noqtis.h
%{_includedir}/nqd.h
%{_libdir}/libnoqtis.so
%{_libdir}/libnqd.so
%{_libdir}/pkgconfig/noqtis.pc
%{_libdir}/cmake/noqtis/
%{_mandir}/man3/*
%{_mandir}/man5/*

%changelog
* Thu Dec 10 2026 Vansh Singh Ruhela <vsruhela@proton.me> - 0.3.1-1
- The package pages carry the project's badges; built and tested on FreeBSD, OpenBSD and NetBSD
- noqtis version --check asks whether a newer release exists
- New: KangarooTwelve, AES-SIV, AES-GCM-SIV and the ChaCha20 stream

* Wed Nov 18 2026 rootcoder007 <278967282+rootcoder007@users.noreply.github.com> - 0.2.2-1
- The Go module is published with the release; every binding names noqtis.dev

* Wed Nov 18 2026 rootcoder007 <278967282+rootcoder007@users.noreply.github.com> - 0.2.1-1
- The Java package on Maven Central carries the data layer

* Mon Nov 16 2026 rootcoder007 <278967282+rootcoder007@users.noreply.github.com> - 0.2.0-1
- A bundle check fails on a missing or unlisted file; sources are never
  written through a symbolic link (security); a partial check says so
- Data layer (data, pack, src, env, commit, diff); signing in pieces

* Sun Nov 01 2026 rootcoder007 <278967282+rootcoder007@users.noreply.github.com> - 0.1.4-1
- Ed25519, SLH-DSA PRF and HQC decapsulation masked against power analysis
- Every signature is checked before it is returned (new error NQEFLT)
- noqtis selftest and nqselftest(): known-answer tests for every family
- noqtis ers: RFC 4998 evidence records keep a seal's time provable
- Progress bar for long seal, check and SLH-DSA signing on a terminal
- Freestanding algorithms-only build (-DNQFREE=ON, -DNQFREESSP=ON)

* Sat Oct 31 2026 rootcoder007 <278967282+rootcoder007@users.noreply.github.com> - 0.1.3-1
- Builds on glibc older than 2.25 (getrandom by system call)

* Fri Oct 30 2026 rootcoder007 <278967282+rootcoder007@users.noreply.github.com> - 0.1.2-1
- Hardening from code scanning; own the zsh and fish completion folders

* Fri Oct 30 2026 rootcoder007 <278967282+rootcoder007@users.noreply.github.com> - 0.1.1-1
- The first release (0.1.0 was not released)

* Wed Oct 28 2026 rootcoder007 <278967282+rootcoder007@users.noreply.github.com> - 0.1.0-1
- First package
