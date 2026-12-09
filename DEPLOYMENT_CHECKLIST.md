# Deployment checklist

- [ ] Back up current GitHub and HF repositories before replacing `README.md`, `app.py` or SDK type.
- [ ] Review all source files and `requirements.txt`.
- [ ] Create a private `PCG_SESSION_SECRET` (never commit it).
- [ ] Configure persistent `/data` volume or managed database before storing accounts.
- [ ] Run `python -m unittest discover -s tests -v`.
- [ ] Run Docker build and smoke test `/healthz` and sign-in workflow.
- [ ] Change Space SDK to `docker` using the supplied README metadata.
- [ ] Configure HTTPS, secrets, storage and restart policies.
- [ ] Verify mobile responsiveness and corporate blue design.
- [ ] Do not claim real laptop protection, mailbox automation or model inference until independently verified.
- [ ] Obtain a security review before exposing real user accounts.
