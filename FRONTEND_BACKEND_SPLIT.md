# Frontend / Backend split (Streamlit Cloud on two accounts)

The full working app runs as the **backend** on the developer's Streamlit Cloud account.
The client's repo holds only a thin **frontend shell** that loads the backend inside a
full-screen frame. All data access, login, Super Admin, Danger Zone, pricing, chatbot,
and credentials live in the backend — never in the client's repo.

## 1. Generate one shared access token

On your machine, generate a random token (do **not** put it in any `.py` file or GitHub):

```powershell
[Convert]::ToBase64String((1..32 | ForEach-Object { Get-Random -Maximum 256 }) -as [byte[]])
```

Save it somewhere private. You will paste the **same** token into two secret panels.

## 2. Deploy the backend (your GitHub + your Streamlit Cloud account)

- Repo: `https://github.com/MehdiaHumais/IHS-Streamlit` (`mehdia` remote)
- Main file: `streamlit_app.py`
- Python: `3.11` (`runtime.txt`), requirements: `requirements.txt`, packages: `packages.txt`
- In **App settings → Secrets**, add all existing secrets **plus**:

```toml
[frontend]
access_token = "<YOUR_LONG_RANDOM_TOKEN>"
```

Also keep `[superadmin]`, `[superadmin_recovery]`, `[service_account]`,
`[google_config.google_sheet]`, and your AI provider key(s) there.

Resulting URL looks like: `https://<your-name>-ihs-streamlit.streamlit.app`

## 3. Deploy the frontend shell (client's GitHub + client's Streamlit Cloud account)

Push **only the contents of `frontend_deploy/`** as the root of the client's repo:

```
streamlit_app.py
requirements.txt
.streamlit/config.toml
```

- Main file: `streamlit_app.py`
- In **App settings → Secrets**, set:

```toml
[backend]
url = "https://<your-backend-app>.streamlit.app"
access_token = "<YOUR_LONG_RANDOM_TOKEN>"
```

No Google service account, no AI keys, no Super Admin credentials, no data files
are present in this repo.

## 4. How access control works

- The frontend appends `?access_token=...` when loading the backend frame.
- The backend checks that value against `[frontend] access_token` in **its own** secrets.
- Wrong or missing token → backend shows a blank "Application unavailable" screen.
- If no token is configured on the backend, standalone/local access still works.

## 5. Turning access off / back on

| Goal | Action (on **your** backend Cloud app) |
|---|---|
| Pause immediately | Settings → **Pause app** |
| Revoke client without pausing | Change or remove `[frontend] access_token` in backend secrets |
| Restore after payment | Put the token back / Resume app |

Nothing is deleted or damaged, so this is fully reversible.

## 6. Local test

```powershell
# Terminal 1 — backend with token required
$env:IHS_FRONTEND_ACCESS_TOKEN = "<YOUR_LONG_RANDOM_TOKEN>"
python -m streamlit run streamlit_app.py --server.port 8501

# Terminal 2 — frontend shell
$env:BACKEND_APP_URL = "http://localhost:8501"
$env:BACKEND_ACCESS_TOKEN = "<YOUR_LONG_RANDOM_TOKEN>"
python -m streamlit run frontend_deploy/streamlit_app.py --server.port 8502
```

Open `http://localhost:8502`. If the backend is paused or the token is wrong,
the shell shows "Application is temporarily unavailable" / "Application unavailable".

## 7. Notes

- Query parameters such as `?view=doctors` are forwarded to the backend automatically.
- A direct "Open full app ↗" link is included in the shell in case iframe embedding
  is blocked by a client browser or corporate policy; it carries the same token.
- If the client later wants a REST API instead of an embedded app, the backend can be
  moved to a FastAPI service on a free no-card host and the same shell swapped for
  HTTP calls.
