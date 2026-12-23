# Backend configuration

## Google Places results

Enable the Google Places API (New) and billing for your Google Cloud project, then add a restricted key to `backend/.env`:

```env
GOOGLE_PLACES_API_KEY=your-key
```

Keep the key on the backend; do not expose it to the frontend or commit it. The API searches with the best available GitHub or Gravatar name and returns up to three matching places with Google-provided review data. A name match is not evidence that the person owns, visited, or reviewed a place. Reviews shown are reviews **about the place**, not reviews authored by the searched person.

Requesting review text uses Google Places' Enterprise + Atmosphere fields and can incur additional charges. The Places API returns up to five reviews per place. Only the Places API's exempt place IDs are persisted; place details and reviews are fetched again for display, in accordance with Google's caching restrictions. The UI attributes Google Maps content and reviewer authors.

Use **Refresh Live** for a fresh lookup of an existing saved search after adding or changing the key.

## Breach exposure

Have I Been Pwned can report whether an email appears in known breaches. Add a key to `backend/.env`:

```env
HIBP_API_KEY=your-key
```

The lookup returns breach name, date, domain, and exposed data classes such as email addresses or passwords. It does not download leaked passwords, hashes, or other secret values from those incidents.

## Public profile details

GitHub results include up to five recently updated public repositories, with language, description, stars, forks, topics, and update date. The request asks GitHub for public repositories and filters out any response marked private.

LinkedIn results are limited to the public page preview (title, summary, image, and link) when available. LinkedIn may gate profile sections such as employment and education behind sign-in; the app does not attempt to bypass those restrictions. Company details come from public homepage metadata and linked social URLs, not from a verified employment relationship.

Web mentions are found through public search-index results for the exact email, known username, and—when available—full name with or without the public company name. Name-only results are explicitly marked as low-confidence candidates. They should be checked at the source before being attributed to the email owner; the app does not crawl login-gated pages.

See Google's [Places API policies](https://developers.google.com/maps/documentation/places/web-service/policies) and [Place Details review fields](https://developers.google.com/maps/documentation/places/web-service/place-details#reviews).

Run the focused backend tests from this directory:

```powershell
.\venv\Scripts\python.exe -m unittest test_google_places -v
```
