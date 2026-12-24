import { BLOCKED_EXTENSION_IDS } from '../data/defaultPolicy';
import type { HisnPolicy } from '../types/policy';
import { normalizeDomain } from './crypto';
import { CTL_PY, DAEMON_PY, GUI_PY, UI_HTML, UI_SERVER_PY } from './scriptTemplates';

function escapeRegexForBash(input: string): string {
  return input.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function buildTrayScript(): string {
  return `#!/usr/bin/env python3
"""
حصن فيدورا — أيقونة شريط النظام (AppIndicator3)
"""
import subprocess
import sys

def main():
    try:
        import gi
        gi.require_version("Gtk", "3.0")
        from gi.repository import Gtk
        gi.require_version("AyatanaAppIndicator3", "0.1")
        from gi.repository import AyatanaAppIndicator3 as AppIndicator
    except Exception:
        sys.exit(0)

    ind = AppIndicator.Indicator.new(
        "hisn-fedora-tray",
        "security-high",
        AppIndicator.IndicatorCategory.APPLICATION_STATUS,
    )
    ind.set_status(AppIndicator.IndicatorStatus.ACTIVE)

    menu = Gtk.Menu()
    open_item = Gtk.MenuItem(label="فتح لوحة حصن فيدورا")
    open_item.connect("activate", lambda *_: subprocess.Popen(["/usr/local/bin/hisn-fedora"]))
    menu.append(open_item)

    status_item = Gtk.MenuItem(label="عرض الحالة السريعة")
    status_item.connect("activate", lambda *_: subprocess.Popen(["notify-send", "-a", "حصن فيدورا", "الحماية نشطة", "تفحّص الحالة عبر: sudo hisn-ctl status"]))
    menu.append(status_item)

    quit_item = Gtk.MenuItem(label="إخفاء الأيقونة")
    quit_item.connect("activate", lambda *_: Gtk.main_quit())
    menu.append(quit_item)

    menu.show_all()
    ind.set_menu(menu)
    Gtk.main()

if __name__ == "__main__":
    main()
`;
}

export function generateInstallerScript(policy: HisnPolicy): string {
  const nowIso = new Date().toISOString();
  const safePolicy: HisnPolicy = {
    ...policy,
    updatedAt: nowIso,
  };

  const enabledDomains = Array.from(
    new Set(
      policy.sites
        .filter((s) => s.enabled)
        .map((s) => normalizeDomain(s.domain))
        .filter(Boolean)
    )
  ).sort();

  const allowDomains = Array.from(
    new Set(policy.allowlistDomains.map((d) => normalizeDomain(d)).filter(Boolean))
  ).sort();

  const policyJson = JSON.stringify(safePolicy, null, 2);

  const pubView = {
    version: policy.version,
    profileName: policy.profileName,
    updatedAt: nowIso,
    strictModeActive: policy.strictModeActive,
    allowlistMode: policy.allowlistMode,
    allowlistDomains: allowDomains,
    hardLockReason: policy.hardLockReason,
    sleepLockEnabled: policy.sleepLockEnabled,
    sleepLockStart: policy.sleepLockStart,
    sleepLockEnd: policy.sleepLockEnd,
    earnTimeEnabled: policy.earnTimeEnabled,
    earnTimeFocusMinutes: policy.earnTimeFocusMinutes,
    earnTimeRewardMinutes: policy.earnTimeRewardMinutes,
    earnedRewardMinutes: policy.earnedRewardMinutes,
    sites: policy.sites.map((s) => ({
      domain: s.domain,
      mode: s.mode,
      enabled: s.enabled,
      dailyLimitMinutes: s.dailyLimitMinutes,
    })),
    apps: policy.apps.map((a) => ({
      name: a.name,
      processName: a.processName,
      flatpakId: a.flatpakId,
      mode: a.mode,
      enabled: a.enabled,
      dailyLimitMinutes: a.dailyLimitMinutes,
    })),
  };
  const pubViewJson = JSON.stringify(pubView, null, 2);

  // /etc/hosts entries
  const hostsLines: string[] = [];
  for (const d of enabledDomains) {
    hostsLines.push(`0.0.0.0 ${d}`, `0.0.0.0 www.${d}`, `:: ${d}`);
  }
  if (policy.vpn.enforceSafeSearch) {
    hostsLines.push(
      '# SafeSearch VIPs',
      '216.239.38.120 www.google.com',
      '216.239.38.120 google.com',
      '204.79.197.220 www.bing.com'
    );
    if (!enabledDomains.includes('youtube.com')) {
      hostsLines.push(
        '216.239.38.120 www.youtube.com',
        '216.239.38.120 m.youtube.com'
      );
    }
  }

  // systemd-resolved config
  const resolvedLines: string[] = [
    '# حصن فيدورا — إعدادات systemd-resolved المتوافقة مع Fedora Workstation',
    '[Resolve]',
  ];
  if (policy.vpn.familyDnsEnabled) {
    resolvedLines.push('DNS=1.1.1.3 1.0.0.3 9.9.9.11', 'FallbackDNS=9.9.9.11 1.0.0.3');
  }
  resolvedLines.push(
    `DNSOverTLS=${policy.vpn.blockDohDot ? 'no' : 'opportunistic'}`,
    'ReadEtcHosts=yes',
    'Cache=no-negative',
    ''
  );

  // NetworkManager dnsmasq wildcard sinkhole
  const dnsmasqLines: string[] = [
    '# حصن فيدورا — Wildcard DNS Sinkhole (للعمل مع NetworkManager dns=dnsmasq)',
    '# يمنع جميع النطاقات المحظورة ونطاقاتها الفرعية دون التعارض مع systemd-resolved.',
    'cache-size=0',
    '',
  ];
  for (const d of enabledDomains) {
    dnsmasqLines.push(`address=/${d}/0.0.0.0`, `address=/${d}/::`);
  }
  if (policy.vpn.blockDohDot) {
    dnsmasqLines.push(
      '',
      '# تعطيل Canary Domains للـ DoH في Firefox و Chrome',
      'address=/use-application-dns.net/',
      'address=/mask.icloud.com/',
      'address=/mask-h2.icloud.com/'
    );
  }
  dnsmasqLines.push('');

  // nftables kernel rules
  const vpn = policy.vpn;
  const nftRules: string[] = [];
  if (vpn.enforceKernelNftables) {
    if (vpn.blockOpenVpn) {
      nftRules.push(
        '    # OpenVPN',
        '    udp dport 1194 counter drop comment "hisn-block-openvpn-udp"',
        '    tcp dport 1194 counter drop comment "hisn-block-openvpn-tcp"'
      );
    }
    if (vpn.blockWireGuard) {
      nftRules.push(
        '    # WireGuard',
        '    udp dport 51820 counter drop comment "hisn-block-wireguard"'
      );
    }
    if (vpn.blockIpsec) {
      nftRules.push(
        '    # IPsec / IKEv2',
        '    udp dport { 500, 4500 } counter drop comment "hisn-block-ipsec"',
        '    ip protocol esp counter drop comment "hisn-block-esp"',
        '    ip6 nexthdr esp counter drop comment "hisn-block-esp6"'
      );
    }
    if (vpn.blockPptpL2tp) {
      nftRules.push(
        '    # PPTP / L2TP',
        '    tcp dport 1723 counter drop comment "hisn-block-pptp"',
        '    udp dport 1701 counter drop comment "hisn-block-l2tp"'
      );
    }
    if (vpn.blockWarp) {
      nftRules.push(
        '    # Cloudflare WARP',
        '    udp dport 2408 counter drop comment "hisn-block-warp"'
      );
    }
    if (vpn.blockTor) {
      nftRules.push(
        '    # Tor Network',
        '    tcp dport { 9001, 9030, 9050, 9150 } counter drop comment "hisn-block-tor"'
      );
    }
    if (vpn.blockShadowsocks) {
      nftRules.push(
        '    # Shadowsocks / SOCKS5',
        '    tcp dport { 1080, 8388, 8443 } counter drop comment "hisn-block-shadowsocks"'
      );
    }
    if (vpn.blockQuic) {
      nftRules.push(
        '    # QUIC (HTTP/3)',
        '    udp dport 443 counter drop comment "hisn-block-quic"'
      );
    }
    if (vpn.blockDohDot) {
      nftRules.push(
        '    # DNS-over-TLS (DoT) & public DoH resolvers (IPv4 + IPv6)',
        '    tcp dport 853 counter drop comment "hisn-block-dot-tcp"',
        '    udp dport 853 counter drop comment "hisn-block-dot-udp"',
        '    ip daddr { 1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.9, 149.112.112.112, 208.67.222.222, 208.67.220.220 } tcp dport 443 counter drop comment "hisn-block-doh-ipv4"',
        '    ip6 daddr { 2606:4700:4700::1111, 2606:4700:4700::1001, 2001:4860:4860::8888, 2001:4860:4860::8844, 2620:fe::fe } tcp dport 443 counter drop comment "hisn-block-doh-ipv6"'
      );
    }
    const extraPorts = vpn.extraBlockedPorts
      .map((p) => Number(p))
      .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);
    if (extraPorts.length > 0) {
      nftRules.push(
        '    # SOCKS / HTTP Proxy bypass ports',
        `    tcp dport { ${Array.from(new Set(extraPorts)).join(', ')} } counter drop comment "hisn-block-proxy-ports"`
      );
    }
  }

  // Browser enterprise policies
  const urlBlockList = policy.allowlistMode
    ? ['*']
    : enabledDomains.flatMap((d) => [`*://${d}/*`, `*://*.${d}/*`]);

  const urlAllowList = policy.allowlistMode
    ? [
        ...allowDomains.flatMap((d) => [`*://${d}/*`, `*://*.${d}/*`]),
        'http://127.0.0.1:47820/*',
        'http://localhost:47820/*',
      ]
    : [];

  const extSettings: Record<string, { installation_mode: 'blocked' }> = {};
  if (vpn.blockProxyExtensions) {
    for (const id of BLOCKED_EXTENSION_IDS) {
      extSettings[id] = { installation_mode: 'blocked' };
    }
  }

  const chromePolicy: Record<string, unknown> = {
    URLBlocklist: urlBlockList,
    DnsOverHttpsMode: vpn.blockDohDot ? 'off' : 'automatic',
    ProxyMode: vpn.blockBrowserVpnFlags ? 'direct' : 'system',
    IncognitoModeAvailability: vpn.blockBrowserVpnFlags ? 1 : 0,
    BrowserGuestModeEnabled: !vpn.blockBrowserVpnFlags,
    DeveloperToolsAvailability: policy.tamper.immutableConfigs ? 2 : 1,
  };
  if (urlAllowList.length > 0) chromePolicy.URLAllowlist = urlAllowList;
  if (vpn.enforceSafeSearch) {
    chromePolicy.ForceGoogleSafeSearch = true;
    chromePolicy.ForceYouTubeRestrict = 2;
  }
  if (Object.keys(extSettings).length > 0) {
    chromePolicy.ExtensionSettings = extSettings;
  }

  const ffPolicy: Record<string, unknown> = {
    DNSOverHTTPS: {
      Enabled: !vpn.blockDohDot,
      Locked: vpn.blockDohDot,
    },
    DisablePrivateBrowsing: vpn.blockBrowserVpnFlags,
    DisableDeveloperTools: policy.tamper.immutableConfigs,
    WebsiteFilter: policy.allowlistMode
      ? { Block: ['<all_urls>'], Exceptions: urlAllowList }
      : { Block: urlBlockList },
    Proxy: {
      Mode: vpn.blockBrowserVpnFlags ? 'none' : 'system',
      Locked: vpn.blockBrowserVpnFlags,
    },
  };
  if (vpn.blockDohDot) {
    ffPolicy.Preferences = {
      'network.trr.mode': {
        Value: 5,
        Status: 'locked',
      },
    };
  }
  const firefoxPolicyJson = JSON.stringify({ policies: ffPolicy }, null, 2);
  const chromePolicyJson = JSON.stringify(chromePolicy, null, 2);

  // Blocked interfaces regex for NM dispatcher
  const ifacePrefixes = (
    vpn.blockedInterfaces.length > 0
      ? vpn.blockedInterfaces
      : ['tun', 'tap', 'wg', 'ppp', 'proton', 'nordlynx', 'mullvad']
  )
    .map((p) => p.trim())
    .filter(Boolean)
    .map(escapeRegexForBash);
  const ifaceRegex = `^(${ifacePrefixes.join('|')})[0-9a-zA-Z_-]*$`;

  // Flatpak mask commands for every enabled app with enforceMask & flatpakId
  const flatpakMaskLines = policy.apps
    .filter((a) => a.enabled && a.enforceMask && a.flatpakId && /^[a-zA-Z0-9._-]+$/.test(a.flatpakId))
    .map((a) => `flatpak mask "${a.flatpakId}" 2>/dev/null || true`);

  const flatpakBrowserSection = vpn.applyFlatpakBrowsers
    ? `echo "  نسخ سياسات المتصفحات إلى نسخ Flatpak..."
for uhome in /home/*; do
  va="\${uhome}/.var/app"
  [[ -d "\${va}" ]] || continue
  for fpid in com.google.Chrome org.chromium.Chromium com.brave.Browser; do
    if [[ -d "\${va}/\${fpid}" ]]; then
      mkdir -p "\${va}/\${fpid}/config/policies/managed"
      cp /etc/opt/chrome/policies/managed/hisn.json "\${va}/\${fpid}/config/policies/managed/hisn.json"
    fi
  done
  if [[ -d "\${va}/org.mozilla.firefox" ]]; then
    mkdir -p "\${va}/org.mozilla.firefox/config/firefox/distribution"
    cp /etc/firefox/policies/policies.json "\${va}/org.mozilla.firefox/config/firefox/distribution/policies.json"
  fi
done`
    : '# Flatpak browser policy copy disabled';

  const traySection = policy.tamper.installSystemTray
    ? `cat << 'HISN_TRAY_EOF' > /usr/local/bin/hisn-tray.py
${buildTrayScript()}
HISN_TRAY_EOF
chmod 755 /usr/local/bin/hisn-tray.py
mkdir -p /etc/xdg/autostart
cat << 'HISN_TRAY_DESKTOP_EOF' > /etc/xdg/autostart/hisn-tray.desktop
[Desktop Entry]
Name=حصن فيدورا (شريط النظام)
Exec=/usr/bin/python3 /usr/local/bin/hisn-tray.py
Icon=security-high
Terminal=false
Type=Application
X-GNOME-Autostart-enabled=true
HISN_TRAY_DESKTOP_EOF`
    : '# System tray applet disabled';

  const immutableSection = policy.tamper.immutableConfigs
    ? `echo "[7/8] تفعيل الحماية ضد التجاوز والتعديل (chattr +i)..."
for f in /etc/hosts /etc/hisn-fedora/policy.json /etc/hisn-fedora/hosts.hisn /etc/nftables.d/hisn.nft /etc/systemd/resolved.conf.d/hisn-dns.conf /etc/opt/chrome/policies/managed/hisn.json /etc/chromium/policies/managed/hisn.json /etc/brave/policies/managed/hisn.json /etc/firefox/policies/policies.json /usr/lib64/firefox/distribution/policies.json /usr/local/bin/hisn-daemon.py; do
  if [[ -f "$f" ]]; then
    chattr +i "$f" 2>/dev/null || true
  fi
done`
    : `echo "[7/8] تم تخطي قفل chattr +i وفق إعدادات السياسة الحالية."`;

  const watchdogBlock = policy.tamper.systemdWatchdog
    ? `systemctl enable --now hisn-watchdog.timer`
    : `# Watchdog timer disabled by policy`;

  return `#!/usr/bin/env bash
# إعادة التشغيل باستخدام bash تلقائيًا إذا تم الاستدعاء بـ sh
if [ -z "\${BASH_VERSION:-}" ]; then
  exec bash "$0" "$@"
fi
# ==============================================================================
# حصن فيدورا (Hisn Fedora) — مثبّت الحظر الصارم ومضاد الـ VPN لنظام Fedora Linux
# التشغيل: sudo bash install-hisn-fedora.sh
# متوافق مع: Fedora 39 / 40 / 41 / 42 Workstation & Server (متوافق مع firewalld + SELinux + Btrfs)
# ==============================================================================
set -euo pipefail

if [[ \${EUID} -ne 0 ]]; then
  echo "✗ يرجى تشغيل المثبّت بصلاحيات المشرف: sudo bash install-hisn-fedora.sh"
  exit 1
fi

echo "=== بدء تثبيت حصن فيدورا (${policy.profileName.replace(/["`$\\]/g, '')}) ==="

echo "[1/8] التحقق من توفر الحزم المطلوبة عبر dnf..."
MISSING_PKGS=""
for pkg in nftables python3 python3-gobject gtk3 webkit2gtk4.1 e2fsprogs NetworkManager policycoreutils google-noto-sans-arabic-fonts libnotify libayatana-appindicator-gtk3; do
  if ! rpm -q "$pkg" >/dev/null 2>&1; then
    MISSING_PKGS="\${MISSING_PKGS} \${pkg}"
  fi
done
if [[ -n "\${MISSING_PKGS}" ]]; then
  echo "  جاري تثبيت:\${MISSING_PKGS}"
  dnf install -y \${MISSING_PKGS} || echo "  ⚠ تعذّر تثبيت بعض الحزم الاختيارية، سيتابع التثبيت."
fi

# إزالة القفل السابق إن وجد قبل التحديث
for f in /etc/hosts /etc/hisn-fedora/policy.json /etc/hisn-fedora/hosts.hisn /etc/nftables.d/hisn.nft /etc/systemd/resolved.conf.d/hisn-dns.conf /etc/NetworkManager/dnsmasq.d/hisn-block.conf /etc/opt/chrome/policies/managed/hisn.json /etc/chromium/policies/managed/hisn.json /etc/brave/policies/managed/hisn.json /etc/firefox/policies/policies.json /usr/lib64/firefox/distribution/policies.json /usr/local/bin/hisn-daemon.py; do
  chattr -i "$f" 2>/dev/null || true
done

echo "[2/8] إنشاء المجلدات وحفظ السياسة المشفّرة..."
mkdir -p /etc/hisn-fedora /var/lib/hisn-fedora /etc/nftables.d /etc/systemd/resolved.conf.d /etc/NetworkManager/dnsmasq.d /etc/dnsmasq.d
mkdir -p /etc/opt/chrome/policies/managed /etc/chromium/policies/managed /etc/brave/policies/managed /etc/firefox/policies

if [[ ! -f /etc/hisn-fedora/hosts.orig ]]; then
  cp /etc/hosts /etc/hisn-fedora/hosts.orig
fi

cat << 'HISN_POLICY_EOF' > /etc/hisn-fedora/policy.json
${policyJson}
HISN_POLICY_EOF
chmod 600 /etc/hisn-fedora/policy.json

cat << 'HISN_PUBVIEW_EOF' > /etc/hisn-fedora/public-view.json
${pubViewJson}
HISN_PUBVIEW_EOF
chmod 644 /etc/hisn-fedora/public-view.json

echo "[3/8] تطبيق حظر /etc/hosts وإعدادات systemd-resolved (بدون تعارض منفذ 53)..."
{
  cat /etc/hisn-fedora/hosts.orig
  echo ""
  echo "# --- BEGIN HISN FEDORA BLOCKLIST ---"
  cat << 'HISN_HOSTS_EOF'
${hostsLines.join('\n')}
HISN_HOSTS_EOF
  echo "# --- END HISN FEDORA BLOCKLIST ---"
} > /etc/hosts
cp /etc/hosts /etc/hisn-fedora/hosts.hisn

cat << 'HISN_RES_EOF' > /etc/systemd/resolved.conf.d/hisn-dns.conf
${resolvedLines.join('\n')}
HISN_RES_EOF
systemctl reload-or-restart systemd-resolved >/dev/null 2>&1 || true
resolvectl flush-caches >/dev/null 2>&1 || true
${policy.tamper.preventClockTamper ? 'timedatectl set-ntp true >/dev/null 2>&1 || true' : '# NTP sync skipped'}

cat << 'HISN_DNSMASQ_EOF' > /etc/NetworkManager/dnsmasq.d/hisn-block.conf
${dnsmasqLines.join('\n')}
HISN_DNSMASQ_EOF

echo "[4/8] تطبيق قواعد نواة Linux (nftables) بشكل متوافق مع firewalld..."
cat << 'HISN_NFT_EOF' > /etc/nftables.d/hisn.nft
#!/usr/sbin/nft -f
# حصن فيدورا — قواعد نواة Linux (nftables) متوافقة مع firewalld على Fedora
# يتم تحميلها بأمر: nft delete table inet hisn_guard; nft -f /etc/nftables.d/hisn.nft

table inet hisn_guard {
  chain output {
    type filter hook output priority 0; policy accept;

    # السماح بحركة الشبكة المحلية فقط (Loopback)
    oifname "lo" accept

${nftRules.join('\n')}
  }
}

HISN_NFT_EOF
nft list table inet hisn_guard >/dev/null 2>&1 && nft delete table inet hisn_guard || true
if nft -f /etc/nftables.d/hisn.nft; then
  echo "  ✓ تم تحميل قواعد inet hisn_guard في النواة بنجاح."
else
  echo "  ⚠ تعذّر تحميل قواعد nftables حاليًا — سيعيد الحارس المحاولة تلقائيًا."
fi

echo "[5/8] تثبيت سياسات المتصفحات المؤسسية (Chrome / Chromium / Brave / Firefox)..."
cat << 'HISN_CHROME_EOF' > /etc/opt/chrome/policies/managed/hisn.json
${chromePolicyJson}
HISN_CHROME_EOF
cp /etc/opt/chrome/policies/managed/hisn.json /etc/chromium/policies/managed/hisn.json
cp /etc/opt/chrome/policies/managed/hisn.json /etc/brave/policies/managed/hisn.json

cat << 'HISN_FF_EOF' > /etc/firefox/policies/policies.json
${firefoxPolicyJson}
HISN_FF_EOF

if [[ -d /usr/lib64/firefox ]]; then
  mkdir -p /usr/lib64/firefox/distribution
  cp /etc/firefox/policies/policies.json /usr/lib64/firefox/distribution/policies.json
fi

${flatpakBrowserSection}

echo "[6/8] تثبيت حارس الخلفية ومانع واجهات VPN وأداة hisn-ctl..."
cat << 'HISN_VPNGUARD_EOF' > /etc/NetworkManager/dispatcher.d/99-hisn-vpn-guard
#!/usr/bin/env bash
# حصن فيدورا — NetworkManager Dispatcher
# يقطع فورًا أي واجهة VPN أو نفق عند محاولة تشغيله على Fedora

IFACE="\${1:-}"
STATUS="\${2:-}"
LOG_DB="/var/lib/hisn-fedora/usage.db"

if [[ "\${STATUS}" == "up" || "\${STATUS}" == "vpn-up" || "\${STATUS}" == "pre-up" ]]; then
  if [[ "\${IFACE}" =~ ${ifaceRegex} ]]; then
    logger -t hisn-fedora "VPN interface blocked: \${IFACE} (\${STATUS})"
    ip link set dev "\${IFACE}" down 2>/dev/null || true
    nmcli device disconnect "\${IFACE}" 2>/dev/null || true
    if [[ -f "\${LOG_DB}" ]]; then
      python3 -c "import sqlite3,datetime; c=sqlite3.connect('\${LOG_DB}', timeout=5.0); c.execute('INSERT INTO logs (timestamp,type,target,detail,layer,severity) VALUES (?,?,?,?,?,?)', (datetime.datetime.now(datetime.timezone.utc).isoformat(),'vpn_blocked','\${IFACE}','تم قطع واجهة VPN فور محاولة الاتصال','NetworkManager Guard','critical')); c.commit(); c.close()" 2>/dev/null || true
    fi
  fi
fi

HISN_VPNGUARD_EOF
chmod 755 /etc/NetworkManager/dispatcher.d/99-hisn-vpn-guard

cat << 'HISN_DAEMON_EOF' > /usr/local/bin/hisn-daemon.py
${DAEMON_PY}
HISN_DAEMON_EOF
chmod 755 /usr/local/bin/hisn-daemon.py

cat << 'HISN_CTL_EOF' > /usr/local/bin/hisn-ctl
${CTL_PY}
HISN_CTL_EOF
chmod 755 /usr/local/bin/hisn-ctl

mkdir -p /usr/local/share/hisn-fedora
cat << 'HISN_UI_HTML_EOF' > /usr/local/share/hisn-fedora/ui.html
${UI_HTML}
HISN_UI_HTML_EOF
chmod 644 /usr/local/share/hisn-fedora/ui.html

cat << 'HISN_UI_SRV_EOF' > /usr/local/bin/hisn-ui-server.py
${UI_SERVER_PY}
HISN_UI_SRV_EOF
chmod 755 /usr/local/bin/hisn-ui-server.py

cat << 'HISN_GUI_EOF' > /usr/local/bin/hisn-gui.py
${GUI_PY}
HISN_GUI_EOF
chmod 755 /usr/local/bin/hisn-gui.py
ln -sf /usr/local/bin/hisn-gui.py /usr/local/bin/hisn-fedora

cat << 'HISN_UI_SVC_EOF' > /etc/systemd/system/hisn-ui.service
[Unit]
Description=Hisn Fedora Local Control Backend (127.0.0.1 only)
After=hisn-fedora.service network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/bin/hisn-ui-server.py
Restart=always
RestartSec=2
User=root

[Install]
WantedBy=multi-user.target
HISN_UI_SVC_EOF

cat << 'HISN_DESKTOP_EOF' > /usr/share/applications/hisn-fedora.desktop
[Desktop Entry]
Name=حصن فيدورا
GenericName=حظر صارم ومضاد للـ VPN
Comment=تطبيق سطح مكتب لحظر المواقع والتطبيقات وإدارة الإنتاجية
Exec=/usr/local/bin/hisn-fedora
Icon=security-high
StartupWMClass=hisn-fedora
Terminal=false
Type=Application
Categories=Utility;System;Security;
HISN_DESKTOP_EOF
update-desktop-database /usr/share/applications >/dev/null 2>&1 || true

${traySection}

${flatpakMaskLines.length > 0 ? flatpakMaskLines.join('\n') : '# No Flatpak masks configured'}

cat << 'HISN_SVC_EOF' > /etc/systemd/system/hisn-fedora.service
[Unit]
Description=Hisn Fedora Strict Blocker & Anti-VPN Daemon
After=network-online.target firewalld.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/bin/hisn-daemon.py
Restart=always
RestartSec=2
User=root

[Install]
WantedBy=multi-user.target
HISN_SVC_EOF

cat << 'HISN_WD_SVC_EOF' > /etc/systemd/system/hisn-watchdog.service
[Unit]
Description=Hisn Fedora Mutual Watchdog Check

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'systemctl is-active --quiet hisn-fedora.service || systemctl start hisn-fedora.service; nft list table inet hisn_guard >/dev/null 2>&1 || nft -f /etc/nftables.d/hisn.nft'
HISN_WD_SVC_EOF

cat << 'HISN_WD_TMR_EOF' > /etc/systemd/system/hisn-watchdog.timer
[Unit]
Description=Run Hisn Fedora Watchdog every 15s

[Timer]
OnBootSec=10s
OnUnitActiveSec=15s

[Install]
WantedBy=timers.target
HISN_WD_TMR_EOF

restorecon -Rv /etc/hisn-fedora /etc/NetworkManager/dispatcher.d /usr/local/bin /etc/opt/chrome/policies /etc/firefox/policies /etc/systemd/resolved.conf.d >/dev/null 2>&1 || true

systemctl daemon-reload
systemctl enable --now hisn-fedora.service
systemctl enable --now hisn-ui.service
${watchdogBlock}

sleep 1
if ! systemctl is-active --quiet hisn-fedora.service; then
  echo "⚠ تعذّر تشغيل خدمة hisn-fedora.service — التفاصيل:"
  journalctl -u hisn-fedora.service -n 20 --no-pager || true
else
  echo "  ✓ خدمة hisn-fedora.service تعمل بنجاح."
fi

${immutableSection}

echo "[8/8] اكتمل التثبيت!"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "مهم: أعد تشغيل المتصفح (Chrome / Firefox / Brave) لتفعيل السياسات الجديدة."
echo "✓ تشغيل التطبيق الأصلي: ابحث عن «حصن فيدورا» في قائمة التطبيقات أو نفّذ: hisn-fedora"
echo "✓ حالة الخدمة:    sudo hisn-ctl status"
echo "✓ تشخيص شامل:     sudo hisn-ctl diagnose"
echo "✓ عرض السجلات:    sudo hisn-ctl logs"
echo "✓ تصدير السجلات:  sudo hisn-ctl export-logs --format json > usage.json"
echo "✓ فك القفل مؤقتًا: sudo hisn-ctl unlock"
echo "✓ إزالة البرنامج:  sudo hisn-ctl uninstall"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
`;
}
