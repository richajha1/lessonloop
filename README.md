# LessonLoop

A Flask-based lesson marketplace that connects students and teachers. Students can browse approved teacher profiles and request lessons; teachers can accept, decline, or complete requests; admins can approve teacher applications and pause or reactivate accounts.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export SECRET_KEY="replace-this-with-a-long-random-value"
flask --app app run --debug
```

The SQLite database (`classride.db`) is created automatically on first request.

## Create an administrator

In another terminal, with the environment activated:

```bash
flask --app app create-admin
```

The command securely prompts for an email, name, and password. Do not expose this command or development server publicly.

## Accounts and access

- Students can register and begin requesting lessons immediately.
- Teacher registrations require a subject and are held for administrator approval.
- Admins sign in through the regular sign-in page and are redirected to the control room.
- Set a unique, unpredictable `SECRET_KEY` before deployment. For production, also run behind HTTPS and a production WSGI server.
