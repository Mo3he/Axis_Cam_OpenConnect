# Changelog

All notable changes to this project are documented here. Each version
links to its full release notes on GitHub.

The format is based on [Keep a Changelog](https://keepachangelog.com/).

## 0.1.8 - 2026-12-25

- Changes to the app; still upstream 9.21.
- The VPN server now sees OpenConnect's version as `v9.21` instead of `v9.21-unknown`.
- AnyConnect: UDP comes back after a lost connection. Before, the tunnel went on over
  TCP only until the next new connection.
- The status shows the transport that is really used: when UDP stops working while the
  VPN stays up, it says *SSL (TCP)*.
  Before, it could stay on *Connection lost, reconnecting* although the VPN worked.

## 0.1.7 - 2026-12-23

- Changes to the app; still upstream 9.21.
- **Security:** another website could change the app's settings through the
  browser of somebody who was logged in to the camera. Changes now need the
  header `X-OpenConnect-Action`, which other websites can't send. Scripts that change
  settings through `api/` must send it too, with any value.
  The camera's own API can still be misused this way, which Axis
  [can't change](https://www.axis.com/files/faq/Advisory_Cross-Site_Request_Forgery.pdf):
  don't open other websites while logged in as an administrator.
- A setting changed through the camera's own API (`param.cgi`) in the moment the
  app starts is now used about 5 seconds later. Before, the app could miss it
  and work with the old value until its next restart.
- New look for the app's page, like Event Engine and the camera's own pages: a
  menu on the left (Connection, Settings, Log), the state of the VPN always at
  the top, and a layout for phones. An app that is not set up yet opens on
  Settings. All settings and functions are the same.
- The page tells when there is a newer version, with a link to it, and has a
  *Check for updates* button. The browser asks GitHub at most once a day.
- The menu can be reduced to its icons, with the button at the left of the header.
- New setting **Protocol**: besides GlobalProtect, the app can use OpenConnect's other
  protocols: AnyConnect (Cisco, ocserv), Fortinet, F5 BIG-IP, Pulse Connect Secure,
  Juniper Network Connect and Array Networks. For these, sign-in is with a password
  and one-time codes; single sign-on is for GlobalProtect only. The README says which
  were tested. Existing connections stay on GlobalProtect. If a server wants single
  sign-on, the page says that the app can't do it and lets you choose another group.
  The groups are shown once in every sign-in, also when one is saved.
- The state says "No answer" when the app does not answer, not "Loading" for ever.
- Asked to stop while it was still starting, as right after an update, the app
  could miss that and stop only after up to 90 seconds. It now stops at once.
- After an update, the browser fetches the page's new style and script files by itself.
  Before, it could go on using the old ones, and the page looked wrong until a forced refresh.

## 0.1.6 - 2026-12-20

- Update to upstream 9.21.

## 0.1.5 - 2026-12-19

- Update to upstream 9.20.

## 0.1.4 - 2026-12-12

- Update to upstream 9.21.

## 0.1.3 - 2026-12-11

- Update to upstream 9.20.

## 0.1.2 - 2026-11-29

- Settings can no longer hold a line break, whoever set it (settings page,
  API or `param.cgi`): the app removes it within 30 s. AXIS OS cannot read a
  line break back from a setting, so the next install or upgrade failed,
  AXIS OS removed the app, and installing it again could fail the same way.
- Update to upstream 9.21.
- Stop signing in every few seconds when the gateway refuses each new session
  (for example a policy that accepts the login but not the tunnel). The first
  refusal still signs in again at once, as when a saved session has expired;
  further refusals wait 15 s, doubling up to 10 minutes, and the status says
  why. Before, the camera signed in about every 5 seconds, flooding the
  portal's logs and risking an account lockout.
- The package now ships `THIRD_PARTY_LICENSES.txt` with the licenses of
  OpenSSL, libxml2, zlib, the CA bundle and every Go module in the netstack
  sidecar, read from the sources at build time.

## 0.1.1 - 2026-11-13

- Update to upstream 9.21.
- Fix HTTPS over the tunnel on AXIS OS 13. Its web server answers `127.0.0.1`
  in plain HTTP on every port, 443 included, so HTTPS to the camera through
  the tunnel failed. Forwarded ports and the inbound SOCKS5 proxy now connect
  to `[::1]`, which every AXIS OS version serves like the network (with TLS on
  443). Forwarded ports fall back to `127.0.0.1` for services that listen only
  there (such as port 80 on an HTTPS-only device).
- The inbound SOCKS5 proxy no longer reaches services that listen only on
  `127.0.0.1`, such as apps' settings back ends, which have no login of their
  own; a peer on the VPN could otherwise read or change them without the
  camera's credentials. For services that listen only on IPv4 it falls back to
  `127.0.0.2`, so every service reachable from the camera's LAN stays
  reachable over the VPN.

## 0.1.0

- Initial release of OpenConnect VPN: a GlobalProtect-compatible client built
  on libopenconnect 9.21, running in userspace as the `sdk` user with the shared
  gVisor netstack data plane. Tested against Prisma Access with Entra ID SAML.
- Sign in from the settings page: password, one-time code and challenge forms
  are relayed live from the portal, and SAML single sign-on runs in the
  browser (any MFA) with a "Send to camera" bookmark or paste to finish,
  including a second gateway sign-in when the portal issues no override cookie.
  A rejected sign-in result is never resubmitted.
- The gateway session is kept and reused for reconnects and restarts until the
  gateway ends it; a stored password is optional, for portals that need nothing
  else. Disabling the VPN logs out and discards the session.
- The HIP report describes the camera itself: model, serial number, AXIS OS
  version, hostname and network interfaces, with no invented security products.
- Portal or direct gateway connections, client certificates, certificate
  pinning and CA upload.
- Lockout-safe retry policy and a status card with a "reconnecting" state
  while the gateway connection recovers.
- Outbound proxies default to 28080/21080 so they do not collide with the other
  VPN apps on the same camera; a port that is still taken is shown as a warning.
- Optional keep-alive (off by default) that sends a DNS query through the
  tunnel at a set interval, for gateways whose idle timeout would otherwise end
  the session of an unwatched camera.
