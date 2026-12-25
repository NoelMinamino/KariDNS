%global debug_package %{nil}

Name:           dag
Version:        %{?version}%{!?version:1.0.0}
Release:        1%{?dist}
Summary:        DNS Anomaly Generator - High-performance DNS query tool and fuzzer

License:        MIT
URL:            https://github.com/NoelMinamino/KariDNS
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  openssl-devel
BuildRequires:  zlib-devel
Requires:       openssl-libs
Requires:       zlib

%description
DAG (DNS Anomaly Generator) is a modern, high-performance command-line DNS query tool
and anomaly injection/fuzzer. It supports UDP, TCP, multiple target servers, detailed
wire hexdump analysis, TSIG signing/verification, EDNS options, and intentional packet malformation.

%prep
%autosetup -n KariDNS-%{version}

%build
test -f dag || make dag
test -f dnsswarm || make dnsswarm
test -f dnsqps || make DQ_XDP_CFLAGS= dnsqps   # no AF_XDP path: the package needs no libxdp or libbpf

%install
rm -rf %{buildroot}
# dag, dnsqps, dnsswarm and their manual pages, from the list of the Makefile (docs/building.md "Installing"); rpmbuild compresses the page
make install-dag install-man-dag DESTDIR=%{buildroot} PREFIX=%{_prefix} BINDIR=%{_bindir} MANDIR=%{_mandir} BINMODE=0755 MANCOMPRESS=no

%files
%license LICENSE
%doc README.md docs/dag.md docs/dnsqps.md docs/dnsswarm.md
%{_bindir}/dag
%{_bindir}/dnsqps
%{_bindir}/dnsswarm
%{_mandir}/man1/dag-replay.1*
%{_mandir}/man1/dag.1*
%{_mandir}/man1/dnsqps.1*
%{_mandir}/man1/dnsswarm.1*

%changelog
* Sun Aug 23 2026 Noel Minamino <NoelMinamino@users.noreply.github.com> - 1.0.0-1
- Initial packaging for dag
