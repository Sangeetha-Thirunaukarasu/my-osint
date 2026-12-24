import React, { useEffect, useRef, useState } from "react";
import {
  Search,
  Building2,
  Globe,
  MapPin,
  Mail,
  Code2,
  ChevronDown,
  ChevronUp,
  ExternalLink,
  Loader2,
  History,
  Download,
  RefreshCw,
  Trash2,
  Database,
} from "lucide-react";

interface HistoryItem {
  email: string;
  full_name: string;
  account_type: string;
  email_provider: string;
  updated_at: string;
}

interface PublicPage {
  fetched: boolean;
  reason?: string;
  title?: string | null;
  summary?: string | null;
  image_url?: string | null;
  final_url?: string;
}

interface LinkedInProfile {
  url: string;
  title?: string;
  snippet?: string;
  matched_name?: string;
  matched_by?: string;
  public_page?: PublicPage;
}

interface GitHubRepository {
  name: string;
  full_name: string;
  description?: string | null;
  url: string;
  language?: string | null;
  stars: number;
  forks: number;
  updated_at?: string | null;
  topics: string[];
  fork: boolean;
  archived: boolean;
}

interface MapsProfile {
  url?: string;
  kind?: string;
  title?: string;
  matched_name?: string;
  matched_by?: string;
  public_page?: PublicPage;
  review_matches?: WebMention[];
  review_search_status?: "ok" | "empty";
  review_search_notice?: string;
}

interface SocialProfileDetails {
  full_name?: string;
  about?: string;
  website?: string;
  created_at?: string;
  followers?: number;
  following?: number;
  posts?: number;
  boards?: number;
  models?: number;
  datasets?: number;
  spaces?: number;
  avatar_url?: string;
}

interface SocialProfile {
  url: string;
  platform?: string;
  label?: string;
  username?: string;
  title?: string;
  snippet?: string;
  bio?: string | null;
  avatar_url?: string | null;
  details?: SocialProfileDetails;
  matched_name?: string;
  matched_by?: string;
  public_page?: PublicPage;
}

interface RedditProfile {
  url: string;
  username: string;
  created_utc?: number | null;
  karma?: number | null;
  bio?: string | null;
  avatar_url?: string | null;
  avatar_matched?: boolean;
}

interface WebMention {
  title: string;
  url: string;
  snippet: string;
  matched_on?: string;
  matched_terms?: string[];
  match_confidence?: "high" | "medium" | "low";
}

interface SearchResponse {
  cached?: boolean;
  cached_at?: string;
  hero: {
    full_name: string;
    avatar_url: string | null;
    avatar_source?: "GitHub" | "Gravatar" | null;
    company_or_domain: string;
    location: string | null;
    account_type: "Corporate" | "Personal";
    email_provider: string;
  };
  domain_intel: {
    email: string;
    domain: string;
    account_type: string;
    deliverable: boolean;
    mx_records: string[];
    email_provider: string;
  };
  company: {
    website: string;
    title: string;
    description: string | null;
    og_image: string | null;
    socials: Record<string, string>;
  } | null;
  profiles: {
    github: {
      username: string;
      full_name: string | null;
      avatar_url: string;
      company: string | null;
      bio: string | null;
      location: string | null;
      blog?: string | null;
      public_repos: number;
      public_gists?: number;
      followers: number;
      following?: number;
      created_at?: string | null;
      updated_at?: string | null;
      profile_url: string;
      twitter?: string | null;
      repositories?: GitHubRepository[];
      repositories_status?: "ok" | "error";
      repositories_error?: string | null;
    } | null;
    gravatar: {
      display_name: string | null;
      avatar_url: string;
      bio: string | null;
      location: string | null;
      profile_url: string;
      websites?: string[];
      linked_accounts?: { site: string | null; url: string | null }[];
    } | null;
    maps?: MapsProfile | null;
    google?: {
      provider?: string;
      profile_available: boolean;
      note: string;
    } | null;
    pgp?: {
      found: boolean;
      keys: { key_id?: string; fingerprint?: string; names?: string[] }[];
    } | null;
    linkedin?: LinkedInProfile | string | null;
    reddit?: RedditProfile | string | null;
    instagram?: SocialProfile | string | null;
    facebook?: SocialProfile | string | null;
    social?: SocialProfile[];
    web_mentions?: WebMention[];
    posts?: {
      linkedin?: WebMention[];
      google?: WebMention[];
    };
    places?: {
      location?: string | null;
      location_source?: string | null;
      workplace?: string | null;
      items?: {
        name?: string;
        address?: string;
        url?: string;
        kind?: string;
        source_url?: string;
      }[];
    } | null;
  };
  breaches?: {
    status?: "ok" | "empty" | "not_configured" | "error" | string;
    error?: string;
    breaches?: {
      name?: string | null;
      title?: string | null;
      domain?: string | null;
      breach_date?: string | null;
      added_date?: string | null;
      pwn_count?: number | null;
      data_classes?: string[];
      description?: string | null;
      is_verified?: boolean;
      is_sensitive?: boolean;
    }[];
  };
  web_search?: {
    source?: string;
    status?: string;
    result_count?: number;
    note?: string;
    error?: string;
    match_notice?: string;
  };
  accounts?: {
    registered: string[];
    rate_limited: string[];
  };
  platforms: string[];
}

function mailProviderLabel(data: SearchResponse): string {
  const domain = data.domain_intel.domain.toLowerCase();
  if (domain === "gmail.com" || domain === "googlemail.com") return "Gmail";
  return data.hero.email_provider;
}

function photoSource(data: SearchResponse): string | null {
  if (data.hero.avatar_source) return data.hero.avatar_source;
  if (data.hero.avatar_url && data.hero.avatar_url === data.profiles.github?.avatar_url) return "GitHub";
  if (data.hero.avatar_url && data.hero.avatar_url === data.profiles.gravatar?.avatar_url) return "Gravatar";
  return null;
}

function asLinkedIn(value: LinkedInProfile | string | null | undefined): LinkedInProfile | null {
  if (!value) return null;
  if (typeof value === "string") return { url: value, matched_by: "email_mention" };
  return value.url ? value : null;
}

function usefulSummary(summary?: string | null): string | null {
  if (!summary) return null;
  const value = summary.toLowerCase();
  const generic = [
    "find local businesses",
    "sign in",
    "log in",
    "log into",
    "connect with friends",
    "login wall",
    "google does not publish",
    "share your videos with friends",
    "biggest collection of ideas",
    "see instagram photos and videos",
    "instagram photos and videos",
    "join facebook",
    "is on facebook",
    "profile | pinterest",
    "google maps",
    "make your day",
  ];
  if (generic.some((phrase) => value.includes(phrase))) return null;
  const firstChunk = summary.trim().split(/\.\.\.|…/)[0].replace(/\s+/g, " ").trim();
  const trimmed = firstChunk || summary.trim();
  if (trimmed.length <= 280) return trimmed;
  return `${trimmed.slice(0, 280).replace(/\s+\S*$/, "")}…`;
}

function linkedinHeadline(title?: string | null, fullName?: string | null): string | null {
  const cleaned = personalTitle(title).replace(/\s*\|\s*LinkedIn$/i, "").trim();
  if (!cleaned) return null;
  const name = (fullName || "").trim();
  if (name && cleaned.toLowerCase().startsWith(name.toLowerCase())) {
    const rest = cleaned.slice(name.length).replace(/^\s*[-–|]\s*/, "").trim();
    return rest || null;
  }
  if (cleaned.includes(" - ")) {
    return cleaned.split(" - ").slice(1).join(" - ").trim() || null;
  }
  return null;
}

function personalTitle(title?: string | null): string {
  return (title || "")
    .replace(/\s*[•·]\s*Instagram photos and videos$/i, "")
    .replace(/\s*-\s*Profile\s*\|\s*Pinterest$/i, "")
    .replace(/\s*\|\s*(LinkedIn|Facebook|Pinterest|YouTube|TikTok|GitLab|Medium)$/i, "")
    .trim();
}

function personalBio(platform: string | undefined, summary?: string | null): string | null {
  if (!summary) return null;
  if ((platform || "").toLowerCase() === "instagram") {
    const quoted = summary.match(/on Instagram:\s*"(.*)"\s*$/i);
    if (quoted?.[1]?.trim()) return quoted[1].trim();
    const stats = summary.match(/(\d[\d,.]*\s+Followers?,\s+\d[\d,.]*\s+Following,\s+\d[\d,.]*\s+Posts?)/i);
    if (stats) return stats[1];
  }
  return usefulSummary(summary);
}

function isGenericProfileTitle(title?: string | null): boolean {
  const value = (title || "").trim().toLowerCase();
  if (!value) return true;
  if (["x", "twitter", "instagram", "facebook", "pinterest", "tiktok", "youtube", "medium", "gitlab"].includes(value)) {
    return true;
  }
  return value.includes("make your day");
}

function usefulSocial(profile?: SocialProfile | string | null): SocialProfile | string | null {
  if (!profile) return null;
  if (typeof profile === "string") return profile;
  const matchedBy = profile.matched_by || "";
  if (["github_name", "gravatar_name", "email_local_part", "name", "name_candidate"].includes(matchedBy)) {
    return null;
  }
  if (!profile.url) return null;
  const title = profile.title || profile.public_page?.title;
  if (isGenericProfileTitle(title)) return null;
  const hasProfileText = Boolean(
    profile.title || profile.snippet || profile.bio || profile.public_page?.title || profile.public_page?.summary,
  );
  return hasProfileText ? profile : null;
}

function usefulSocialList(profiles?: SocialProfile[]): SocialProfile[] {
  return (profiles ?? []).filter((profile) => Boolean(usefulSocial(profile)));
}

function confirmedMatch(matchedOn?: string): boolean {
  return matchedOn === "email" || matchedOn === "email_username" || matchedOn === "username" || matchedOn === "username_and_name";
}

function usefulMaps(maps?: MapsProfile | null): MapsProfile | null {
  if (!maps) return null;
  const reviewMatches = (maps.review_matches ?? []).filter((match) => confirmedMatch(match.matched_on));
  const confirmedProfile = maps.matched_by === "email" || maps.matched_by === "email_mention" || maps.matched_by === "email_username";
  if (!confirmedProfile && reviewMatches.length === 0) return null;
  return { ...maps, review_matches: reviewMatches };
}

function usefulMentions(mentions: WebMention[]): WebMention[] {
  return mentions.filter((mention) => {
    const blob = `${mention.title} ${mention.url}`.toLowerCase();
    if (blob.includes("accounts.google.com") || blob.includes("myaccount.google.com")) return false;
    if (blob.includes("support.google.com")) return false;
    if (/sign in|log in|gmail - google accounts/.test(blob)) return false;
    if (!confirmedMatch(mention.matched_on)) return false;
    return Boolean(mention.title || mention.url);
  });
}

function usefulPosts(posts?: WebMention[]): WebMention[] {
  return (posts ?? []).filter((post) => Boolean(post.url && (post.title || post.snippet)));
}

function showCompanyName(data: SearchResponse): boolean {
  const company = data.hero.company_or_domain?.trim();
  if (!company) return false;
  return company.toLowerCase() !== data.domain_intel.domain.toLowerCase();
}

const API_BASE = import.meta.env.DEV ? "http://localhost:8000" : "";

function ProfileDetails({ data }: { data: SearchResponse }) {
  const github = data.profiles.github;
  const gravatar = data.profiles.gravatar;
  const linkedin = asLinkedIn(data.profiles.linkedin);
  const maps = usefulMaps(data.profiles.maps);
  const mentions = usefulMentions(data.profiles.web_mentions ?? []);
  const socialProfiles = usefulSocialList(data.profiles.social);
  const instagram = usefulSocial(data.profiles.instagram) || socialProfiles.find((profile) => profile.platform === "instagram") || null;
  const facebook = usefulSocial(data.profiles.facebook) || socialProfiles.find((profile) => profile.platform === "facebook") || null;
  const extraSocial = socialProfiles.filter(
    (profile) => profile.platform !== "instagram" && profile.platform !== "facebook",
  );
  const linkedinPosts = usefulPosts(data.profiles.posts?.linkedin);
  const googlePosts = usefulPosts(data.profiles.posts?.google);
  const placeItems = (data.profiles.places?.items ?? []).filter((item) => Boolean(item.address || item.name));
  const confirmedBreaches = data.breaches?.status === "ok" ? data.breaches.breaches ?? [] : [];
  const linkedinIndexedTitle = linkedin?.title?.trim() || "";
  const linkedinHeading =
    linkedin?.public_page?.title?.trim() ||
    linkedinIndexedTitle ||
    linkedin?.matched_name?.trim() ||
    "LinkedIn profile";
  const linkedinSummary =
    usefulSummary(linkedin?.public_page?.summary) ||
    usefulSummary(linkedin?.snippet) ||
    (linkedinIndexedTitle && linkedinIndexedTitle !== linkedinHeading ? linkedinIndexedTitle : null);
  const linkedinRole = linkedinHeadline(linkedinIndexedTitle || linkedinHeading, data.hero.full_name);
  const gravatarLinks = [
    ...(gravatar?.linked_accounts ?? []).map((account) => account.url).filter(Boolean),
    ...(gravatar?.websites ?? []),
  ] as string[];
  const hasProfile = Boolean(
    github || gravatar || linkedin || maps || data.profiles.reddit || instagram || facebook || extraSocial.length || data.profiles.pgp?.keys?.length || mentions.length || linkedinPosts.length || googlePosts.length || confirmedBreaches.length || placeItems.length || data.hero.location,
  );

  if (!hasProfile) return null;

  return (
    <section className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-4">
      <div className="flex items-center gap-2 font-semibold text-slate-800">
        <Code2 className="w-4 h-4 text-indigo-600" />
        <h3>Profiles</h3>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {github && (
          <article className="p-4 rounded-xl border border-slate-200 space-y-3">
            <div className="flex items-start gap-3">
              {github.avatar_url && (
                <img src={github.avatar_url} alt="" className="w-12 h-12 rounded-full border border-slate-200" />
              )}
              <div className="min-w-0 flex-1">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <p className="font-semibold text-slate-900">{github.full_name || github.username}</p>
                    <p className="text-xs text-slate-500">GitHub · @{github.username}</p>
                  </div>
                  <a href={github.profile_url} target="_blank" rel="noreferrer" className="text-indigo-600 hover:underline text-xs flex items-center gap-1 shrink-0">
                    Open <ExternalLink className="w-3 h-3" />
                  </a>
                </div>
                {github.bio && <p className="text-sm text-slate-600 mt-2">{github.bio}</p>}
              </div>
            </div>
            <div className="flex flex-wrap gap-2 text-xs text-slate-600">
              <span className="px-2 py-1 rounded-md bg-slate-50">{github.public_repos} repos</span>
              <span className="px-2 py-1 rounded-md bg-slate-50">{github.followers} followers</span>
              {github.following != null && <span className="px-2 py-1 rounded-md bg-slate-50">{github.following} following</span>}
              {github.public_gists != null && <span className="px-2 py-1 rounded-md bg-slate-50">{github.public_gists} gists</span>}
              {github.created_at && <span className="px-2 py-1 rounded-md bg-slate-50">Joined {new Date(github.created_at).toLocaleDateString()}</span>}
              {github.updated_at && <span className="px-2 py-1 rounded-md bg-slate-50">Updated {new Date(github.updated_at).toLocaleDateString()}</span>}
              {github.company && <span className="px-2 py-1 rounded-md bg-slate-50">{github.company}</span>}
              {github.location && <span className="px-2 py-1 rounded-md bg-slate-50">{github.location}</span>}
            </div>
            {(github.blog || github.twitter) && (
              <div className="flex flex-col gap-1 text-xs">
                {github.blog && (
                  <a href={github.blog.startsWith("http") ? github.blog : `https://${github.blog}`} target="_blank" rel="noreferrer" className="text-indigo-600 hover:underline truncate">
                    {github.blog}
                  </a>
                )}
                {github.twitter && (
                  <a href={`https://x.com/${github.twitter}`} target="_blank" rel="noreferrer" className="text-indigo-600 hover:underline">
                    @{github.twitter}
                  </a>
                )}
              </div>
            )}
            {github.repositories && github.repositories.length > 0 && (
            <div className="border-t border-slate-100 pt-3 space-y-2">
              <p className="text-xs font-semibold text-slate-700">Recently updated public repositories</p>
              {github.repositories.map((repo) => (
                <div key={repo.full_name} className="rounded-lg bg-slate-50 p-3 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <a href={repo.url} target="_blank" rel="noreferrer" className="text-sm font-medium text-indigo-700 hover:underline">
                      {repo.name}
                    </a>
                    {repo.fork && <span className="text-[10px] text-slate-500">Fork</span>}
                    {repo.archived && <span className="text-[10px] text-amber-700">Archived</span>}
                  </div>
                  {repo.description && <p className="text-xs text-slate-600">{repo.description}</p>}
                  <div className="flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-slate-500">
                    {repo.language && <span>{repo.language}</span>}
                    <span>{repo.stars.toLocaleString()} stars</span>
                    <span>{repo.forks.toLocaleString()} forks</span>
                    {repo.updated_at && <span>Updated {new Date(repo.updated_at).toLocaleDateString()}</span>}
                  </div>
                  {repo.topics.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {repo.topics.slice(0, 5).map((topic) => (
                        <span key={topic} className="rounded-full bg-indigo-50 px-2 py-0.5 text-[10px] text-indigo-700">
                          {topic}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
            )}
          </article>
        )}

        {gravatar && (gravatar.display_name || gravatar.bio || gravatar.avatar_url || gravatarLinks.length > 0) && (
          <article className="p-4 rounded-xl border border-slate-200 space-y-3">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                {gravatar.avatar_url && (
                  <img src={gravatar.avatar_url} alt="" className="w-12 h-12 rounded-full border border-slate-200" />
                )}
                <div>
                  <p className="font-semibold text-slate-900">{gravatar.display_name || "Gravatar"}</p>
                  <p className="text-xs text-slate-500">Gravatar</p>
                  {gravatar.location && <p className="text-xs text-slate-600 mt-1">{gravatar.location}</p>}
                </div>
              </div>
              {gravatar.profile_url && (
                <a href={gravatar.profile_url} target="_blank" rel="noreferrer" className="text-indigo-600 hover:underline text-xs flex items-center gap-1">
                  Open <ExternalLink className="w-3 h-3" />
                </a>
              )}
            </div>
            {gravatar.bio && <p className="text-sm text-slate-600">{gravatar.bio}</p>}
            {gravatarLinks.length > 0 && (
              <div className="flex flex-col gap-1">
                {gravatarLinks.map((site) => (
                  <a key={site} href={site} target="_blank" rel="noreferrer" className="text-xs text-indigo-600 hover:underline truncate">
                    {site}
                  </a>
                ))}
              </div>
            )}
          </article>
        )}

        {data.profiles.pgp?.keys?.map((key) => (
          <article key={key.fingerprint || key.key_id || key.names?.join("-") || "pgp"} className="p-4 rounded-xl border border-slate-200 space-y-1">
            <p className="font-semibold text-slate-900">{key.names?.join(", ") || "Public key"}</p>
            <p className="text-xs text-slate-500">PGP · published name from the public key</p>
            {key.key_id && <p className="text-xs font-mono text-slate-600 break-all">{key.key_id}</p>}
            {key.fingerprint && <p className="text-xs font-mono text-slate-500 break-all">{key.fingerprint}</p>}
          </article>
        ))}

      </div>

      {confirmedBreaches.length > 0 && (
        <div className="space-y-3 border-t border-slate-100 pt-4">
          <h4 className="text-sm font-semibold text-slate-800">Breach exposure</h4>
          {confirmedBreaches.map((breach) => (
            <article key={breach.name || breach.title} className="rounded-xl border border-slate-200 p-4 space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <p className="font-semibold text-slate-900">{breach.title || breach.name}</p>
                {breach.breach_date && (
                  <span className="text-xs text-slate-500">{breach.breach_date}</span>
                )}
              </div>
              {breach.domain && <p className="text-xs text-slate-500">{breach.domain}</p>}
              {breach.data_classes && breach.data_classes.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {breach.data_classes.map((item) => (
                    <span key={item} className="rounded-full bg-slate-100 px-2 py-0.5 text-[10px] text-slate-700">
                      {item}
                    </span>
                  ))}
                </div>
              )}
              {breach.description && <p className="text-xs text-slate-600">{breach.description}</p>}
            </article>
          ))}
        </div>
      )}

      {(data.hero.location || placeItems.length > 0) && (
        <div className="space-y-3 border-t border-slate-100 pt-4">
          <h4 className="text-sm font-semibold text-slate-800">Location &amp; places</h4>
          {data.hero.location && (
            <p className="text-sm text-slate-700 flex items-center gap-1.5">
              <MapPin className="w-4 h-4 text-slate-400" />
              {data.hero.location}
            </p>
          )}
          {placeItems.map((item) => (
            <article key={`${item.kind}-${item.address || item.name}`} className="p-4 rounded-xl border border-slate-200 space-y-1">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <p className="font-semibold text-slate-900">{item.name || item.address}</p>
                  <p className="text-xs text-slate-500">
                    {item.kind === "workplace" ? "Workplace" : item.kind === "place" ? "Place" : "Location"}
                  </p>
                </div>
                {item.url && (
                  <a href={item.url} target="_blank" rel="noreferrer" className="text-indigo-600 hover:underline text-xs flex items-center gap-1 shrink-0">
                    Open <ExternalLink className="w-3 h-3" />
                  </a>
                )}
              </div>
              {item.address && item.address !== item.name && (
                <p className="text-sm text-slate-600">{item.address}</p>
              )}
            </article>
          ))}
        </div>
      )}

      {(linkedin || maps || data.profiles.reddit || instagram || facebook || extraSocial.length > 0 || mentions.length > 0 || linkedinPosts.length > 0 || googlePosts.length > 0) && (
        <div className="space-y-3 border-t border-slate-100 pt-4">
          <h4 className="text-sm font-semibold text-slate-800">Public profiles &amp; web results</h4>
          {(linkedin || data.profiles.reddit || instagram || facebook || extraSocial.length > 0) && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
              {linkedin && (
                <article className="p-4 rounded-xl border border-slate-200 space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <p className="font-semibold text-slate-900">{linkedinHeading}</p>
                      <p className="text-xs text-slate-500">LinkedIn · public profile</p>
                    </div>
                    <a href={linkedin.url} target="_blank" rel="noreferrer" className="text-indigo-600 hover:underline text-xs flex items-center gap-1 shrink-0">
                      Open <ExternalLink className="w-3 h-3" />
                    </a>
                  </div>
                  {linkedin.public_page?.image_url && (
                    <img src={linkedin.public_page.image_url} alt="" className="max-h-40 w-full rounded-lg object-cover" />
                  )}
                  {linkedinRole && (
                    <span className="inline-flex px-2 py-1 rounded-md bg-slate-50 text-xs text-slate-600">{linkedinRole}</span>
                  )}
                  {linkedinSummary && <p className="text-sm text-slate-600">{linkedinSummary}</p>}
                </article>
              )}
              {data.profiles.reddit && (
                <RedditCard profile={data.profiles.reddit} />
              )}
              <SocialCard title="Instagram" profile={instagram} />
              <SocialCard title="Facebook" profile={facebook} />
              {extraSocial.map((profile) => (
                <SocialCard
                  key={`${profile.platform || profile.label}-${profile.url}`}
                  title={profile.label || profile.platform || "Public profile"}
                  profile={profile}
                />
              ))}
            </div>
          )}
          {linkedinPosts.length > 0 && (
            <div className="space-y-2">
              <h5 className="text-xs font-semibold text-slate-700">LinkedIn posts</h5>
              {linkedinPosts.map((post) => (
                <div key={post.url} className="rounded-lg border border-slate-100 px-3 py-2">
                  <a href={post.url} target="_blank" rel="noreferrer" className="text-sm font-medium text-indigo-700 hover:underline">
                    {post.title || post.url}
                  </a>
                  {usefulSummary(post.snippet) && (
                    <p className="text-xs text-slate-600 mt-1">{usefulSummary(post.snippet)}</p>
                  )}
                </div>
              ))}
            </div>
          )}
          {googlePosts.length > 0 && (
            <div className="space-y-2">
              <h5 className="text-xs font-semibold text-slate-700">Google posts</h5>
              {googlePosts.map((post) => (
                <div key={post.url} className="rounded-lg border border-slate-100 px-3 py-2">
                  <a href={post.url} target="_blank" rel="noreferrer" className="text-sm font-medium text-indigo-700 hover:underline">
                    {post.title || post.url}
                  </a>
                  {usefulSummary(post.snippet) && (
                    <p className="text-xs text-slate-600 mt-1">{usefulSummary(post.snippet)}</p>
                  )}
                </div>
              ))}
            </div>
          )}
          {maps && (
            <article className="p-4 rounded-xl border border-slate-200 space-y-3">
              <div className="flex items-start justify-between gap-2">
                <p className="font-semibold text-slate-900">Google Maps</p>
                {maps.url && (
                  <a href={maps.url} target="_blank" rel="noreferrer" className="text-indigo-600 hover:underline text-xs flex items-center gap-1 shrink-0">
                    Open <ExternalLink className="w-3 h-3" />
                  </a>
                )}
              </div>
              {maps.public_page?.summary && (
                <p className="text-sm text-slate-600">{maps.public_page.summary}</p>
              )}
              {maps.review_matches?.map((match) => (
                <div key={match.url} className="border-t border-slate-100 pt-3">
                  <a href={match.url} target="_blank" rel="noreferrer" className="text-sm font-medium text-indigo-700 hover:underline">
                    {match.title || match.url}
                  </a>
                  {usefulSummary(match.snippet) && (
                    <p className="text-xs text-slate-600 mt-1">{match.snippet}</p>
                  )}
                </div>
              ))}
            </article>
          )}
          {mentions.length > 0 && (
            <div className="space-y-2 border-t border-slate-100 pt-3">
              <h5 className="text-xs font-semibold text-slate-700">Other public web matches</h5>
              <ul className="space-y-2">
                {mentions.map((mention) => (
                  <li key={mention.url}>
                    <a href={mention.url} target="_blank" rel="noreferrer" className="text-sm font-medium text-indigo-700 hover:underline">
                      {mention.title || mention.url}
                    </a>
                    {usefulSummary(mention.snippet) && (
                      <p className="text-xs text-slate-600 mt-1 line-clamp-2">{mention.snippet}</p>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

    </section>
  );
}

function SocialCard({ title, profile }: { title: string; profile?: SocialProfile | string | null }) {
  if (!profile) return null;
  const url = typeof profile === "string" ? profile : profile.url;
  const indexedTitle = typeof profile === "string" ? "" : personalTitle(profile.title);
  const headline = typeof profile === "string"
    ? title
    : personalTitle(profile.public_page?.title) || indexedTitle || profile.matched_name?.trim() || title;
  const platform = typeof profile === "string" ? title : profile.platform || title;
  const summary = typeof profile === "string"
    ? null
    : personalBio(platform, profile.bio) ||
      personalBio(platform, profile.snippet) ||
      personalBio(platform, profile.public_page?.summary);
  const details = typeof profile === "string" ? undefined : profile.details;
  const avatar = typeof profile === "string" ? null : profile.avatar_url || details?.avatar_url || profile.public_page?.image_url;
  const username = typeof profile === "string" ? null : profile.username;
  const joined = details?.created_at ? new Date(details.created_at).toLocaleDateString() : null;
  const website = details?.website;
  if (!url) return null;
  return (
    <article className="p-4 rounded-xl border border-slate-200 space-y-2">
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-start gap-3 min-w-0">
          {avatar && (
            <img src={avatar} alt="" className="w-10 h-10 rounded-full border border-slate-200 object-cover" />
          )}
          <div className="min-w-0">
            <p className="font-semibold text-slate-900">{headline}</p>
            <p className="text-xs text-slate-500">
              {title}
              {username ? ` · @${username}` : ""}
            </p>
          </div>
        </div>
        <a href={url} target="_blank" rel="noreferrer" className="text-indigo-600 hover:underline text-xs flex items-center gap-1 shrink-0">
          Open <ExternalLink className="w-3 h-3" />
        </a>
      </div>
      {summary && summary !== `${details?.followers} Followers, ${details?.following} Following, ${details?.posts} Posts` && (
        <p className="text-sm text-slate-600">{summary}</p>
      )}
      {(details?.followers != null || details?.following != null || details?.posts != null || details?.boards != null || details?.models != null || details?.datasets != null || details?.spaces != null || joined) && (
        <div className="flex flex-wrap gap-2 text-xs text-slate-600">
          {details?.followers != null && <span className="px-2 py-1 rounded-md bg-slate-50">{details.followers} followers</span>}
          {details?.following != null && <span className="px-2 py-1 rounded-md bg-slate-50">{details.following} following</span>}
          {details?.posts != null && <span className="px-2 py-1 rounded-md bg-slate-50">{details.posts} {title.toLowerCase() === "pinterest" ? "pins" : "posts"}</span>}
          {details?.boards != null && <span className="px-2 py-1 rounded-md bg-slate-50">{details.boards} boards</span>}
          {details?.models != null && <span className="px-2 py-1 rounded-md bg-slate-50">{details.models} models</span>}
          {details?.datasets != null && <span className="px-2 py-1 rounded-md bg-slate-50">{details.datasets} datasets</span>}
          {details?.spaces != null && <span className="px-2 py-1 rounded-md bg-slate-50">{details.spaces} spaces</span>}
          {joined && <span className="px-2 py-1 rounded-md bg-slate-50">Joined {joined}</span>}
        </div>
      )}
      {website && (
        <a href={website.startsWith("http") ? website : `https://${website}`} target="_blank" rel="noreferrer" className="text-xs text-indigo-600 hover:underline truncate block">
          {website}
        </a>
      )}
    </article>
  );
}

function RedditCard({ profile }: { profile: RedditProfile | string }) {
  const details = typeof profile === "string" ? null : profile;
  const url = typeof profile === "string" ? profile : profile.url;
  const createdAt = details?.created_utc != null && Number.isFinite(details.created_utc)
    ? new Date(details.created_utc * 1000).toLocaleDateString()
    : null;

  return (
    <article className="p-4 rounded-xl border border-slate-200 space-y-3">
      <div className="flex items-start gap-3">
        {details?.avatar_url && (
          <img
            src={details.avatar_url}
            alt=""
            className="w-12 h-12 rounded-full border border-slate-200"
          />
        )}
        <div className="min-w-0 flex-1">
          <div className="flex items-start justify-between gap-2">
            <div>
              <p className="font-semibold text-slate-900">
                {details?.username ? `u/${details.username}` : "Reddit"}
              </p>
              <p className="text-xs text-slate-500">Reddit · public profile</p>
            </div>
            <a href={url} target="_blank" rel="noreferrer" className="text-indigo-600 hover:underline text-xs flex items-center gap-1 shrink-0">
              Open <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        </div>
      </div>
      {details?.bio && <p className="text-sm text-slate-600">{details.bio}</p>}
      {(details?.karma != null || createdAt) && (
        <div className="flex flex-wrap gap-2 text-xs text-slate-600">
          {details?.karma != null && (
            <span className="px-2 py-1 rounded-md bg-slate-50">
              {details.karma.toLocaleString()} karma
            </span>
          )}
          {createdAt && (
            <span className="px-2 py-1 rounded-md bg-slate-50">
              Account created {createdAt}
            </span>
          )}
        </div>
      )}
      {details?.avatar_matched === true && (
        <p className="text-[11px] text-emerald-700">Reddit avatar matches the primary photo.</p>
      )}
    </article>
  );
}

const HISTORY_KEY = "email-osint-recent-searches";

function readLocalHistory(): HistoryItem[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    const items = raw ? JSON.parse(raw) : [];
    return Array.isArray(items) ? items : [];
  } catch {
    return [];
  }
}

function writeLocalHistory(items: HistoryItem[]) {
  localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, 25)));
}

function historyItemFromResult(result: SearchResponse): HistoryItem {
  return {
    email: result.domain_intel.email,
    full_name: result.hero.full_name,
    account_type: result.hero.account_type,
    email_provider: result.hero.email_provider,
    updated_at: result.cached_at || new Date().toISOString(),
  };
}

function downloadHistoryCsv(items: HistoryItem[]) {
  const rows = [
    ["Email", "Full Name", "Account Type", "Email Provider", "Last Searched (UTC)"],
    ...items.map((item) => [
      item.email,
      item.full_name,
      item.account_type,
      item.email_provider,
      item.updated_at,
    ]),
  ];
  const csv = rows
    .map((row) => row.map((value) => `"${String(value ?? "").replace(/"/g, '""')}"`).join(","))
    .join("\n");
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "email_osint_export.csv";
  link.click();
  URL.revokeObjectURL(url);
}

export default function App() {
  const [email, setEmail] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [data, setData] = useState<SearchResponse | null>(null);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [showRawJson, setShowRawJson] = useState(false);
  const searchRequestId = useRef(0);

  const refreshHistory = () => {
    setHistory(readLocalHistory());
  };

  useEffect(() => {
    refreshHistory();
  }, []);

  const handleSearch = async (targetEmail: string, forceRefresh = false) => {
    const clean = targetEmail.trim();
    if (!clean) return;
    const requestId = ++searchRequestId.current;
    const currentEmail = data?.domain_intel.email?.toLowerCase();
    setEmail(clean);
    setLoading(true);
    setError(null);
    setShowRawJson(false);
    if (currentEmail !== clean.toLowerCase()) {
      setData(null);
    }

    try {
      const res = await fetch(`${API_BASE}/api/search`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: clean, force_refresh: forceRefresh }),
      });
      const raw = await res.text();
      let json: SearchResponse & { detail?: string };
      try {
        json = JSON.parse(raw);
      } catch {
        throw new Error(
          res.status === 429 || raw.trim().startsWith("<")
            ? "The lookup service returned a web page instead of results. Wait a minute and try again."
            : "The lookup response was not valid JSON.",
        );
      }
      if (!res.ok) throw new Error(json.detail || "Search failed");
      if (requestId !== searchRequestId.current) return;
      if (!json?.domain_intel?.email || !json?.hero) {
        throw new Error("The lookup response was incomplete.");
      }
      setData(json);
      const nextHistory = [
        historyItemFromResult(json),
        ...readLocalHistory().filter((item) => item.email !== json.domain_intel.email),
      ];
      writeLocalHistory(nextHistory);
      setHistory(nextHistory);
    } catch (err: unknown) {
      if (requestId !== searchRequestId.current) return;
      setError(err instanceof Error ? err.message : "Unable to fetch email intelligence.");
      setData(null);
    } finally {
      if (requestId === searchRequestId.current) setLoading(false);
    }
  };

  const handleDeleteHistory = (e: React.MouseEvent, targetEmail: string) => {
    e.stopPropagation();
    const nextHistory = readLocalHistory().filter((item) => item.email !== targetEmail);
    writeLocalHistory(nextHistory);
    setHistory(nextHistory);
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col lg:flex-row">
      {/* Left Sidebar: Recent Searches + CSV Export */}
      <aside className="w-full lg:w-72 bg-white border-b lg:border-b-0 lg:border-r border-slate-200 p-5 flex flex-col justify-between shrink-0">
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 font-semibold text-slate-800 text-sm">
              <History className="w-4 h-4 text-indigo-600" />
              <span>Recent Searches</span>
            </div>
            <span className="text-xs text-slate-400">{history.length} saved</span>
          </div>

          {history.length === 0 ? (
            <p className="text-xs text-slate-400 py-4">
              No searches yet. Run a lookup to save it in this browser.
            </p>
          ) : (
            <ul className="space-y-1.5 max-h-[60vh] overflow-y-auto pr-1">
              {history.map((item) => (
                <li key={item.email}>
                  <div
                    onClick={() => handleSearch(item.email, false)}
                    className={`group flex items-center justify-between p-2.5 rounded-lg cursor-pointer text-xs border transition ${
                      data?.domain_intel.email === item.email
                        ? "bg-indigo-50 border-indigo-200 text-indigo-900"
                        : "bg-white border-transparent hover:bg-slate-50 hover:border-slate-200"
                    }`}
                  >
                    <div className="truncate pr-2">
                      <p className="font-medium truncate">{item.full_name || item.email}</p>
                      <p className="text-slate-500 truncate text-[11px]">{item.email}</p>
                    </div>
                    <button
                      type="button"
                      title="Remove from cache"
                      onClick={(e) => handleDeleteHistory(e, item.email)}
                      className="opacity-0 group-hover:opacity-100 text-slate-400 hover:text-red-600 p-1 transition"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        {/* One-Click CSV Export */}
        <div className="pt-4 mt-4 border-t border-slate-100">
          <button
            type="button"
            onClick={() => downloadHistoryCsv(history)}
            disabled={history.length === 0}
            className="w-full flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-slate-900 hover:bg-slate-800 disabled:bg-slate-400 text-white text-xs font-medium transition"
          >
            <Download className="w-4 h-4" />
            Export All to CSV
          </button>
        </div>
      </aside>

      {/* Main Dashboard Area */}
      <main className="flex-1 py-10 px-4 sm:px-8">
        <div className="max-w-5xl mx-auto space-y-8">
          {/* 1. Top Search Bar */}
          <section className="text-center space-y-4">
            <h1 className="text-3xl font-bold tracking-tight text-slate-900">
              Email OSINT Lookup
            </h1>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleSearch(email, false);
              }}
              className="flex max-w-xl mx-auto shadow-sm rounded-xl overflow-hidden border border-slate-300 bg-white focus-within:ring-2 focus-within:ring-indigo-500"
            >
              <input
                type="email"
                required
                placeholder="Enter an email address (e.g. name@company.com)"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="flex-1 px-4 py-3 text-sm outline-none"
              />
              <button
                type="submit"
                disabled={loading}
                className="bg-indigo-600 hover:bg-indigo-700 disabled:bg-indigo-400 text-white px-6 py-3 text-sm font-medium flex items-center gap-2 transition"
              >
                {loading ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <Search className="w-4 h-4" />
                )}
                Search
              </button>
            </form>

            {error && (
              <div className="max-w-xl mx-auto p-3 rounded-lg bg-red-50 border border-red-200 text-red-700 text-sm">
                {error}
              </div>
            )}
          </section>

          {loading && !data && (
            <section className="bg-white rounded-2xl border border-slate-200 p-6 shadow-sm flex items-center justify-center gap-3 text-sm text-slate-600">
              <Loader2 className="w-4 h-4 animate-spin text-indigo-600" />
              Looking up {email}…
            </section>
          )}

          {/* Results Dashboard */}
          {data && (
            <div className="space-y-6">
              {/* 2. Hero Identity Card */}
              <section className="bg-white rounded-2xl border border-slate-200 p-6 shadow-sm flex flex-col sm:flex-row items-start gap-6">
                {data.hero.avatar_url ? (
                  <div className="flex flex-col items-center gap-1">
                    <img
                      src={data.hero.avatar_url}
                      alt={data.hero.full_name}
                      className="w-20 h-20 rounded-full object-cover border border-slate-200 bg-slate-100"
                    />
                    {photoSource(data) && (
                      <span className="text-[11px] text-slate-500">Photo from {photoSource(data)}</span>
                    )}
                  </div>
                ) : (
                  <div className="w-20 h-20 rounded-full bg-indigo-100 text-indigo-700 flex items-center justify-center text-2xl font-bold">
                    {data.hero.full_name.charAt(0).toUpperCase()}
                  </div>
                )}

                <div className="flex-1 text-center sm:text-left space-y-2">
                  <div className="flex flex-wrap items-center justify-center sm:justify-start gap-2">
                    <h2 className="text-2xl font-bold text-slate-900">{data.hero.full_name}</h2>
                    <span
                      className={`px-2.5 py-0.5 rounded-full text-xs font-medium ${
                        data.hero.account_type === "Corporate"
                          ? "bg-blue-100 text-blue-800"
                          : "bg-amber-100 text-amber-800"
                      }`}
                    >
                      {data.hero.account_type}
                    </span>
                    <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-emerald-100 text-emerald-800">
                      {mailProviderLabel(data)}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center justify-center sm:justify-start gap-4 text-sm text-slate-600">
                    {showCompanyName(data) && (
                      <span className="flex items-center gap-1.5">
                        <Building2 className="w-4 h-4 text-slate-400" />
                        {data.hero.company_or_domain}
                      </span>
                    )}
                    {data.hero.location && (
                      <span className="flex items-center gap-1.5">
                        <MapPin className="w-4 h-4 text-slate-400" />
                        {data.hero.location}
                      </span>
                    )}
                    <span className="flex items-center gap-1.5">
                      <Mail className="w-4 h-4 text-slate-400" />
                      {data.domain_intel.email}
                    </span>
                  </div>
                </div>

                {/* Cache Status & Force Refresh Button */}
                <div className="flex flex-col items-center sm:items-end gap-2">
                  <span className="inline-flex items-center gap-1 text-[11px] font-medium px-2.5 py-1 rounded-full bg-slate-100 text-slate-600">
                    <Database className="w-3 h-3 text-indigo-500" />
                    {data.cached ? "Saved result" : "Live result"}
                  </span>
                  <button
                    type="button"
                    disabled={loading}
                    onClick={() => handleSearch(data.domain_intel.email, true)}
                    className="inline-flex items-center gap-1.5 text-xs text-indigo-600 hover:text-indigo-800 font-medium"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
                    Refresh Live
                  </button>
                </div>
              </section>

              {data.company && (
                <section className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-3">
                  <div className="flex items-center gap-2 font-semibold text-slate-800">
                    <Globe className="w-4 h-4 text-indigo-600" />
                    <h3>Company</h3>
                  </div>
                  {data.company.og_image && (
                    <img
                      src={data.company.og_image}
                      alt=""
                      loading="lazy"
                      className="max-h-48 w-full rounded-lg object-cover"
                    />
                  )}
                  <a
                    href={data.company.website}
                    target="_blank"
                    rel="noreferrer"
                    className="font-medium text-indigo-600 hover:underline inline-flex items-center gap-1"
                  >
                    {data.company.title}
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                  {data.company.description && (
                    <p className="text-sm text-slate-600 line-clamp-3">{data.company.description}</p>
                  )}
                  {Object.keys(data.company.socials).length > 0 && (
                    <div className="flex flex-wrap gap-2">
                      {Object.entries(data.company.socials).map(([net, url]) => (
                        <a key={net} href={url} target="_blank" rel="noreferrer" className="px-2 py-1 text-xs rounded-md bg-slate-100 hover:bg-slate-200 capitalize text-slate-700">
                          {net}
                        </a>
                      ))}
                    </div>
                  )}
                </section>
              )}

              <ProfileDetails data={data} />

              {/* 4. Raw JSON Accordion */}
              <section className="bg-white rounded-2xl border border-slate-200 overflow-hidden shadow-sm">
                <button
                  type="button"
                  onClick={() => setShowRawJson(!showRawJson)}
                  className="w-full px-5 py-3.5 flex items-center justify-between text-sm font-medium text-slate-700 hover:bg-slate-50 transition"
                >
                  <span>Raw API JSON Response</span>
                  {showRawJson ? (
                    <ChevronUp className="w-4 h-4" />
                  ) : (
                    <ChevronDown className="w-4 h-4" />
                  )}
                </button>
                {showRawJson && (
                  <pre className="p-5 bg-slate-900 text-emerald-400 text-xs overflow-x-auto max-h-96">
                    {JSON.stringify(data, null, 2)}
                  </pre>
                )}
              </section>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}

