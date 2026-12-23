# Email OSINT Lookup

Search an email address and show public profile details from sources such as GitHub, Gravatar, LinkedIn, and other public pages.

## Local development

Backend:

```powershell
cd backend
.\venv\Scripts\python.exe -m uvicorn main:app --reload --port 8000
```

Frontend:

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`.

Optional local secrets stay in `backend/.env` and must not be committed:

```env
GITHUB_TOKEN=your-github-token
```

## Tests

```powershell
cd backend
.\venv\Scripts\python.exe -m unittest test_google_places -v
```

## Render deploy

1. Push this repository to GitHub. Do not commit `backend/.env`.
2. In Render, create a free web service from that GitHub repo, or apply `render.yaml`.
3. Set `GITHUB_TOKEN` in the Render environment settings.
4. Deploy and open the public `onrender.com` URL.

On Render, FastAPI serves both the API and the built frontend from the same URL. Recent Searches stay in each visitor's browser. Free instances sleep after 15 idle minutes and do not keep the SQLite cache after a restart.

A Docker deploy path can be added later. This first deploy uses Render's native Python runtime.
