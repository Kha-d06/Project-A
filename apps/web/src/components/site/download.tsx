"use client";

import { Download, ExternalLink, FileCheck2, Laptop, Puzzle } from "lucide-react";
import { type ReactNode, useEffect, useState, useSyncExternalStore } from "react";

import { PLATFORM_ANCHOR, usePlatform } from "@/components/site/platform-download";
import { ButtonLink } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { cn } from "@/lib/cn";
import { type AndroidRelease, type DesktopReleases, parseAndroid, parseReleaseManifest } from "@/lib/downloads";
import { useI18n } from "@/lib/i18n/client";
import { linuxFamily } from "@/lib/platform";
import { LATEST_CHECKSUMS_URL, LATEST_RELEASE_URL } from "@/lib/releases";

interface Available {
  desktop: DesktopReleases | null;
  android: AndroidRelease | null;
}

/** The release manifest the server publishes with the packages (and the app's updater checks). */
async function manifest(): Promise<DesktopReleases | null> {
  try {
    const response = await fetch("/downloads/desktop/release-manifest.json", { cache: "no-store" });
    if (!response.ok) {
      await response.body?.cancel(); // an unread error page would keep the connection busy
      return null;
    }
    return parseReleaseManifest(await response.json());
  } catch {
    return null;
  }
}

async function android(): Promise<AndroidRelease | null> {
  try {
    const response = await fetch("/downloads/android/latest.json", { cache: "no-store" });
    if (!response.ok) {
      await response.body?.cancel();
      return null;
    }
    return parseAndroid(await response.json());
  } catch {
    return null;
  }
}

function FileLink({ href, label, secondary = false }: { href: string; label: string; secondary?: boolean }) {
  return (
    <a
      href={href}
      download
      className={cn(
        "inline-flex items-center gap-2 rounded-control px-4 py-2 text-sm font-medium",
        secondary ? "border border-line-strong bg-surface text-ink hover:bg-surface-sunken" : "bg-accent text-accent-ink hover:bg-accent-strong",
      )}
    >
      <Download aria-hidden className="size-4" />
      {label}
    </a>
  );
}

function Checksum({ label, value }: { label: string; value: string | null }) {
  const { t } = useI18n();
  if (!value) return null;
  return (
    <details className="text-xs text-ink-faint">
      <summary className="cursor-pointer">{t.extra.download.verify}</summary>
      <p className="mt-1 break-all font-mono" dir="ltr">
        {label}: {value}
      </p>
    </details>
  );
}

/** A platform section; highlighted when it is the visitor's own system. */
function PlatformSection({ id, title, hint, current, children }: { id: string; title: string; hint: string; current: boolean; children: ReactNode }) {
  const { t } = useI18n();
  return (
    <section id={id} aria-labelledby={`${id}-title`} className={cn("scroll-mt-24 space-y-3 rounded-panel border p-5", current ? "border-accent bg-accent-soft/40" : "border-line")}>
      <h2 id={`${id}-title`} className="flex flex-wrap items-center gap-2 font-semibold text-ink">
        {title}
        {current && <span className="rounded-full bg-accent-soft px-2 py-0.5 text-xs font-medium text-accent-strong">{t.extra.download.recommended}</span>}
      </h2>
      <p className="text-sm text-ink-muted">{hint}</p>
      {children}
    </section>
  );
}

export function DownloadView() {
  const { t } = useI18n();
  const d = t.extra.download;
  const platform = usePlatform();
  const [available, setAvailable] = useState<Available | null>(null);
  const family = useSyncExternalStore(
    () => () => {},
    () => linuxFamily(navigator.userAgent),
    () => null,
  );

  useEffect(() => {
    Promise.all([manifest(), android()]).then(([desktop, apk]) => setAvailable({ desktop, android: apk }));
  }, []);

  // Once the page knows the system, bring its section into view (unless a link chose one).
  useEffect(() => {
    if (!available || platform === "unknown" || window.location.hash) return;
    document.getElementById(PLATFORM_ANCHOR[platform])?.scrollIntoView({ block: "center" });
  }, [available, platform]);

  const missing = <p className="text-sm text-ink-muted">{d.notPublished}</p>;
  const base = "/downloads/desktop/";
  const name = d.platformNames[platform] ?? d.platformNames.unknown!;
  const desktop = available?.desktop ?? null;

  return (
    <div className="mx-auto max-w-5xl space-y-8 px-4 py-12 sm:px-6">
      <div className="max-w-2xl space-y-2">
        <h1 className="font-display text-display font-bold text-ink">{d.title}</h1>
        <p className="text-ink-muted">{d.description}</p>
        {platform !== "unknown" && (
          <p className="text-sm text-ink" id="detected-platform">
            {d.detected(name)}
          </p>
        )}
      </div>
      <Alert tone="warning" title={d.unsignedTitle}>
        {d.unsignedBody}
      </Alert>

      <Panel>
        <PanelHeader title={<span className="flex items-center gap-2" id="github-releases"><Download aria-hidden className="size-5" />{d.releasesTitle}</span>} />
        <div className="space-y-3 p-5">
          <p className="text-sm text-ink-muted">{d.releasesBody}</p>
          <div className="flex flex-wrap gap-2">
            <a
              href={LATEST_RELEASE_URL}
              rel="noopener"
              className="inline-flex items-center gap-2 rounded-control bg-accent px-4 py-2 text-sm font-medium text-accent-ink hover:bg-accent-strong"
            >
              <ExternalLink aria-hidden className="size-4" />
              {d.releasesButton}
            </a>
            <a
              href={LATEST_CHECKSUMS_URL}
              rel="noopener"
              className="inline-flex items-center gap-2 rounded-control border border-line-strong bg-surface px-4 py-2 text-sm font-medium text-ink hover:bg-surface-sunken"
            >
              <FileCheck2 aria-hidden className="size-4" />
              <span dir="ltr">{d.checksumsLink}</span>
            </a>
          </div>
          <p className="text-xs text-ink-faint">{d.checksumsHint}</p>
          <p className="text-xs text-ink-faint">{d.notYetReleased}</p>
        </div>
      </Panel>

      {!available ? (
        <p className="text-ink-muted">{d.loading}</p>
      ) : (
        <>
          <Panel>
            <PanelHeader title={<span className="flex items-center gap-2" id="desktop"><Laptop aria-hidden className="size-5" />{d.desktop} · {d.serverCopies}</span>} />
            <div className="grid gap-4 p-5 md:grid-cols-3">
              <PlatformSection id="windows" title={d.windows} hint={d.windowsHint} current={platform === "windows"}>
                {desktop?.windows ? (
                  <>
                    <FileLink href={base + desktop.windows.file} label={d.version(desktop.version)} />
                    <Checksum label={d.sha512} value={desktop.windows.sha512} />
                  </>
                ) : missing}
              </PlatformSection>
              <PlatformSection id="macos" title={d.mac} hint={d.macHint} current={platform === "mac"}>
                {desktop?.mac ? (
                  <>
                    <FileLink href={base + desktop.mac.file} label={d.version(desktop.version)} />
                    <Checksum label={d.sha512} value={desktop.mac.sha512} />
                  </>
                ) : missing}
              </PlatformSection>
              <PlatformSection id="linux" title={d.linux} hint={d.linuxHint} current={platform === "linux"}>
                {desktop && (desktop.deb || desktop.portable) ? (
                  <div className="space-y-2">
                    <div className="flex flex-wrap gap-2">
                      {/* The .deb first on Debian-family systems; the portable build runs anywhere. */}
                      {desktop.deb && <FileLink href={base + desktop.deb.file} label={d.deb} secondary={family === "rpm"} />}
                      {desktop.portable && <FileLink href={base + desktop.portable.file} label={d.portable} secondary={family === "deb"} />}
                    </div>
                    <p className="text-xs text-ink-faint">{d.version(desktop.version)}</p>
                    {desktop.deb && <Checksum label={`.deb ${d.sha512}`} value={desktop.deb.sha512} />}
                    {desktop.portable && <Checksum label={`${d.portable} ${d.sha512}`} value={desktop.portable.sha512} />}
                    <details className="text-sm">
                      <summary className="cursor-pointer text-ink">{d.linuxCommands}</summary>
                      <pre className="mt-2 overflow-x-auto rounded-control bg-surface-sunken p-3 font-mono text-xs text-ink" dir="ltr">
{`${desktop.deb ? `# Debian, Ubuntu, Mint
sudo apt install ./${desktop.deb.file}
` : ""}${desktop.portable ? `# Any distribution
tar -xzf ${desktop.portable.file}
./qalaa/qalaa-daemon --startup enable-now && ./qalaa/qalaa-daemon --integration install` : ""}`}
                      </pre>
                    </details>
                  </div>
                ) : missing}
                <div className="space-y-1 border-t border-line pt-3" id="terminal-protection">
                  <h3 className="text-sm font-semibold text-ink">{d.linuxTerminal}</h3>
                  <p className="text-sm text-ink-muted">{d.linuxTerminalHint}</p>
                  <pre className="overflow-x-auto rounded-control bg-surface-sunken p-3 font-mono text-xs text-ink" dir="ltr">
{`# after opening the app once:
qalaa terminal on
qalaa scan ~/Downloads`}
                  </pre>
                </div>
              </PlatformSection>
            </div>
          </Panel>

          <div className="grid gap-4 md:grid-cols-3">
            <PlatformSection id="android" title={d.android} hint={d.androidHint} current={platform === "android"}>
              {available.android ? (
                <>
                  <FileLink href={`/downloads/android/${available.android.file}`} label={`${d.apk} · ${d.version(available.android.version)}`} />
                  <Checksum label={d.checksum} value={available.android.sha256} />
                </>
              ) : missing}
            </PlatformSection>
            <PlatformSection id="iphone" title={d.iphone} hint={d.iphoneHint} current={platform === "ios"}>
              <ol className="list-decimal space-y-1 ps-5 text-sm text-ink">
                {d.iphoneSteps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
            </PlatformSection>
            <PlatformSection id="extension" title={d.extension} hint={platform === "chromeos" ? d.chromeosHint : d.extensionHint} current={platform === "chromeos"}>
              <ButtonLink href="/browser-protection" variant="secondary" size="sm">
                <Puzzle aria-hidden className="size-4" />
                {d.extensionCta}
              </ButtonLink>
            </PlatformSection>
          </div>

          {!available.desktop && !available.android && <p className="text-sm text-ink-muted">{d.notPublishedHint}</p>}
          <p className="text-sm text-ink-muted">{d.afterInstall}</p>
        </>
      )}
    </div>
  );
}
