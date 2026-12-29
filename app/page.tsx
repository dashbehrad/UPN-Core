import Image from 'next/image'
import {
  ArrowDown,
  ArrowRight,
  Check,
  LockKeyhole,
  Smartphone,
  Split,
  Waypoints,
  Wifi,
} from 'lucide-react'

import { Button } from '@/components/ui/button'
import logo from '../assets/upn-logo.png'

const features = [
  {
    icon: LockKeyhole,
    title: 'Pinned WebRTC',
    description:
      'Every profile pins your server’s DTLS certificate fingerprint and is signed by its Ed25519 identity. A mismatch fails the handshake.',
  },
  {
    icon: Waypoints,
    title: 'WebRTC over UDP',
    description:
      'One UDP port (default 3478, alternates 8443 and 2053) carries the tunnel. No TCP or WebSocket fallback.',
  },
  {
    icon: Wifi,
    title: 'TUN or local proxy',
    description:
      'Windows uses TUN mode by default and falls back to System Proxy when the adapter cannot start; Linux CLI/core offer a local SOCKS5/HTTP proxy.',
  },
  {
    icon: Smartphone,
    title: 'Android VPN',
    description:
      'Route device traffic with Android VpnService, protected tunnel sockets, and profile DNS settings.',
  },
  {
    icon: Split,
    title: 'Split tunneling',
    description:
      'Choose which supported apps use the tunnel. Android app selection matches exact package names.',
  },
]

export default function Home() {
  return (
    <main className="min-h-screen overflow-hidden bg-[#080d18] text-slate-100 selection:bg-cyan-300/30">
      <div className="pointer-events-none absolute inset-x-0 top-0 -z-0 h-[720px] bg-[radial-gradient(ellipse_at_50%_0%,rgba(14,116,144,0.27),transparent_64%)]" />
      <div className="relative z-10 mx-auto max-w-7xl px-6 sm:px-10">
        <header className="flex items-center justify-between border-b border-white/10 py-5">
          <a href="#home" className="flex items-center gap-3" aria-label="UPN home">
            <Image src={logo} alt="" width={40} height={40} className="rounded-xl" priority />
            <span className="text-sm font-semibold tracking-[0.2em] text-white">UPN</span>
          </a>
          <a
            href="https://github.com/dashbehrad/UPN-Core"
            target="_blank"
            rel="noreferrer"
            className="text-sm text-slate-300 transition hover:text-white"
          >
            Source on GitHub <ArrowRight className="ml-1 inline size-4" aria-hidden="true" />
          </a>
        </header>

        <section id="home" className="grid items-center gap-14 py-20 sm:py-28 lg:grid-cols-[1.15fr_0.85fr] lg:py-32">
          <div>
            <p className="mb-6 inline-flex items-center gap-2 rounded-full border border-cyan-300/20 bg-cyan-300/[0.07] px-3 py-1.5 text-xs font-medium tracking-wide text-cyan-200">
              <span className="size-1.5 rounded-full bg-cyan-300" /> Self-hosted · Open source
            </p>
            <h1 className="max-w-3xl text-5xl font-semibold leading-[1.05] tracking-tight text-white sm:text-7xl">
              Your own route.<br />
              <span className="bg-gradient-to-r from-cyan-200 to-blue-400 bg-clip-text text-transparent">Your own server.</span>
            </h1>
            <p className="mt-7 max-w-xl text-lg leading-8 text-slate-300">
              UPN is a private tunnel for your own server. Connect Windows, Linux CLI, and Android clients to an exit server you control.
            </p>
            <div className="mt-9 flex flex-wrap gap-3">
              <Button
                render={<a href="https://github.com/dashbehrad/UPN-Core" target="_blank" rel="noreferrer" />}
                className="h-11 rounded-xl bg-cyan-300 px-5 text-sm font-semibold text-slate-950 hover:bg-cyan-200"
              >
                Explore the repository <ArrowRight className="size-4" aria-hidden="true" />
              </Button>
              <Button
                render={<a href="#how-it-works" />}
                variant="outline"
                className="h-11 rounded-xl border-white/15 bg-white/[0.03] px-5 text-sm text-white hover:bg-white/10 hover:text-white"
              >
                How it works <ArrowDown className="size-4" aria-hidden="true" />
              </Button>
            </div>
            <p className="mt-5 text-xs text-slate-500">You operate the server. UPN does not provide a managed VPN service.</p>
          </div>

          <div className="relative mx-auto w-full max-w-md">
            <div className="absolute inset-8 rounded-full bg-cyan-400/10 blur-3xl" />
            <div className="relative rounded-[2rem] border border-white/10 bg-gradient-to-br from-white/[0.09] to-white/[0.02] p-7 shadow-2xl shadow-black/30 backdrop-blur sm:p-9">
              <div className="flex items-center justify-between border-b border-white/10 pb-5">
                <div className="flex items-center gap-3">
                  <Image src={logo} alt="UPN mark" width={48} height={48} className="rounded-2xl" />
                  <div>
                    <p className="font-medium text-white">Private by design</p>
                    <p className="mt-1 text-xs text-slate-400">Client ↔ your server</p>
                  </div>
                </div>
                <LockKeyhole className="size-5 text-cyan-200" aria-hidden="true" />
              </div>
              <div className="space-y-3 py-6">
                <div className="flex items-center gap-3 rounded-xl border border-white/[0.07] bg-black/20 p-4">
                  <span className="flex size-8 items-center justify-center rounded-lg bg-cyan-300/10 text-cyan-200"><Check className="size-4" aria-hidden="true" /></span>
                  <div><p className="text-sm text-white">DTLS fingerprint pinned</p><p className="mt-1 text-xs text-slate-500">WebRTC identity checked on connect</p></div>
                </div>
                <div className="flex items-center gap-3 rounded-xl border border-white/[0.07] bg-black/20 p-4">
                  <span className="flex size-8 items-center justify-center rounded-lg bg-blue-400/10 text-blue-200"><Waypoints className="size-4" aria-hidden="true" /></span>
                  <div><p className="text-sm text-white">Single UDP port</p><p className="mt-1 text-xs text-slate-500">WebRTC over UDP, default 3478</p></div>
                </div>
              </div>
              <div className="flex items-center justify-between rounded-xl bg-cyan-300/[0.07] px-4 py-3 text-xs">
                <span className="text-slate-300">Server endpoint</span><span className="font-mono text-cyan-200">your VPS · UDP 3478</span>
              </div>
            </div>
          </div>
        </section>

        <section aria-labelledby="features-title" className="border-t border-white/10 py-20 sm:py-24">
          <div className="max-w-2xl">
            <p className="text-xs font-semibold uppercase tracking-[0.22em] text-cyan-300">What’s included</p>
            <h2 id="features-title" className="mt-4 text-3xl font-semibold tracking-tight text-white sm:text-4xl">Useful tools, no pretend features.</h2>
            <p className="mt-4 leading-7 text-slate-400">The clients and server are built around a connection you own and can administer.</p>
          </div>
          <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {features.map(({ icon: Icon, title, description }) => (
              <article key={title} className="rounded-2xl border border-white/10 bg-white/[0.025] p-6 transition hover:border-cyan-300/25 hover:bg-white/[0.04]">
                <span className="flex size-10 items-center justify-center rounded-xl border border-cyan-300/15 bg-cyan-300/[0.07] text-cyan-200"><Icon className="size-5" aria-hidden="true" /></span>
                <h3 className="mt-5 font-medium text-white">{title}</h3>
                <p className="mt-2 text-sm leading-6 text-slate-400">{description}</p>
              </article>
            ))}
          </div>
        </section>

        <section id="how-it-works" className="grid gap-12 border-t border-white/10 py-20 sm:py-24 lg:grid-cols-[0.8fr_1.2fr]">
          <div>
            <p className="text-xs font-semibold uppercase tracking-[0.22em] text-cyan-300">A straightforward setup</p>
            <h2 className="mt-4 text-3xl font-semibold tracking-tight text-white sm:text-4xl">How it works</h2>
            <p className="mt-4 max-w-md leading-7 text-slate-400">Install the server on your VPS, enroll a client, then import its profile on your device.</p>
          </div>
          <ol className="grid gap-3 sm:grid-cols-3">
            {[
              ['01', 'Run your server', 'Use the setup wizard on a supported Linux VPS.'],
              ['02', 'Enroll a device', 'Create a upn://v2 profile that pins the server’s DTLS fingerprint.'],
              ['03', 'Connect securely', 'The client checks the fingerprint and authenticates inside the encrypted session before any traffic is forwarded.'],
            ].map(([number, title, description]) => (
              <li key={number} className="rounded-2xl border border-white/10 bg-white/[0.025] p-5">
                <span className="font-mono text-xs text-cyan-300">{number}</span>
                <h3 className="mt-4 text-sm font-medium text-white">{title}</h3>
                <p className="mt-2 text-sm leading-6 text-slate-400">{description}</p>
              </li>
            ))}
          </ol>
        </section>

        <aside className="mb-16 rounded-2xl border border-amber-200/15 bg-amber-200/[0.04] p-6 sm:mb-20 sm:flex sm:items-start sm:gap-4 sm:p-7">
          <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg bg-amber-200/10 text-amber-200"><Check className="size-4" aria-hidden="true" /></span>
          <div>
            <h2 className="font-medium text-amber-100">Know the boundaries</h2>
            <p className="mt-2 text-sm leading-6 text-slate-300">Linux provides a local SOCKS5/HTTP proxy, not TUN or system-proxy integration. Profile DNS is applied on Android only. UPN is WebRTC-only: there is no TCP or WebSocket fallback, and old upn://v1 profiles must be reissued as upn://v2 from the server. Client authentication uses a token inside the DTLS session; mutual client-key authentication is not implemented.</p>
          </div>
        </aside>

        <footer className="flex flex-col gap-4 border-t border-white/10 py-7 text-sm text-slate-500 sm:flex-row sm:items-center sm:justify-between">
          <p>UPN · Private tunnel for your own server</p>
          <a href="https://github.com/dashbehrad/UPN-Core" target="_blank" rel="noreferrer" className="text-slate-300 transition hover:text-white">View source on GitHub <ArrowRight className="ml-1 inline size-4" aria-hidden="true" /></a>
        </footer>
      </div>
    </main>
  )
}
