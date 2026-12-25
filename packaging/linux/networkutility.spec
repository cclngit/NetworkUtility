# Construit par scripts/installer.sh, qui définit pkgversion et root. Les bibliothèques requises
# sont relevées dans les programmes par rpmbuild.
%global debug_package %{nil}
%global __strip /bin/true
%global _build_id_links none
%global _binary_payload w6.gzdio

Name: networkutility
Version: %{pkgversion}
Release: 1
Summary: Discover, identify and manage network devices
License: MIT
URL: https://github.com/cclngit/NetworkUtility
Recommends: vulkan-loader
Recommends: polkit
Recommends: openssh-clients

%description
Desktop app and netutil command-line tool to discover, identify and manage the
devices on your network.

%install
cp -a %{root}/. %{buildroot}/

%files
/usr/bin/netutil
/usr/bin/netutil-gui
/usr/share/applications/networkutility.desktop
%dir /usr/share/doc/networkutility
/usr/share/doc/networkutility/copyright
