"""Sorting the OpenSSF malicious-package feed so the few that matter stand out.

Most entries are throwaway typosquats or mass-published spam ("baileys" variants under hundreds of scopes).
What a developer needs to see first:
  compromised - a well-known package name itself, or a record that says the real package was hijacked
  typosquat   - one or two letters away from a well-known package (t = the package it imitates)
  other       - everything else
Families: same ecosystem + same imitated package (or, failing that, the same base name with scope and trailing
numbers removed) published 5+ times are folded into one row on the page (fam = that name).
"""
import functools
import re

POPULAR = {
    "npm": """react react-dom next vue nuxt svelte @angular/core angular express koa fastify axios lodash underscore
        moment dayjs date-fns chalk commander yargs debug dotenv uuid nanoid classnames clsx zod yup joi ajv
        webpack vite rollup esbuild parcel babel @babel/core typescript ts-node eslint prettier jest vitest mocha
        chai sinon puppeteer playwright cheerio jsdom node-fetch got request superagent ws socket.io socket.io-client
        mongoose mongodb mysql mysql2 pg sequelize prisma @prisma/client typeorm knex redis ioredis sqlite3 better-sqlite3
        jsonwebtoken bcrypt bcryptjs passport cors helmet body-parser cookie-parser multer morgan winston pino
        nodemon pm2 concurrently cross-env rimraf glob minimatch semver fs-extra mkdirp chokidar inquirer ora
        tailwindcss postcss autoprefixer sass less styled-components @emotion/react @mui/material antd bootstrap
        jquery three d3 chart.js echarts rxjs redux @reduxjs/toolkit zustand mobx react-router react-router-dom
        @tanstack/react-query swr formik react-hook-form framer-motion @supabase/supabase-js firebase
        @aws-sdk/client-s3 aws-sdk @google-cloud/storage stripe openai @anthropic-ai/sdk langchain @langchain/core
        ai @vercel/ai discord.js telegraf @whiskeysockets/baileys baileys whatsapp-web.js ethers web3 @solana/web3.js
        electron @electron/remote sharp jimp canvas pdfkit xlsx papaparse marked markdown-it highlight.js
        nodemailer twilio @sendgrid/mail graphql apollo-server @apollo/client node-cron cron bull bullmq
        http-proxy-middleware http-server serve vercel netlify-cli @nestjs/core @nestjs/common class-validator
        reflect-metadata tslib core-js regenerator-runtime colors event-stream ua-parser-js coa rc""".split(),
    "PyPI": """requests urllib3 httpx aiohttp numpy pandas scipy matplotlib seaborn scikit-learn tensorflow torch
        torchvision keras transformers datasets tokenizers huggingface-hub accelerate diffusers openai anthropic
        langchain langchain-core langchain-community llama-index ollama tiktoken pydantic fastapi starlette uvicorn
        gunicorn flask django djangorestframework celery redis sqlalchemy psycopg2 psycopg2-binary psycopg pymysql
        pymongo boto3 botocore awscli google-cloud-storage azure-storage-blob pillow opencv-python beautifulsoup4
        lxml selenium playwright scrapy pyyaml toml python-dotenv click typer rich tqdm colorama cryptography
        pycryptodome paramiko pyjwt bcrypt passlib jinja2 markupsafe werkzeug itsdangerous setuptools wheel pip
        virtualenv poetry pytest tox black flake8 mypy isort pylint ruff streamlit gradio jupyter notebook ipython
        discord.py python-telegram-bot web3 solana selenium-wire pyautogui pynput keyboard pywin32 psutil
        dnspython twilio stripe sentry-sdk loguru""".split(),
}
POPULAR = {e: {n.lower() for n in names} for e, names in POPULAR.items()}
_ORDERED = {e: sorted(names) for e, names in POPULAR.items()}  # deterministic match order

# Every OSV malicious record says the machine "should be considered fully compromised", so the bare word means
# nothing here; only phrases about the package or its maintainer being taken over count.
COMPROMISE_RE = re.compile(r"(maintainer|account|publisher|author|token|credential)s?\W+(\w+\W+){0,4}(was|were|been|got)\W+(\w+\W+){0,2}"
                           r"(compromised|hijacked|stolen|taken over)|compromised (maintainer|account|npm token|credentials|version|release)|"
                           r"(account|package|maintainer|repository|npm|pypi)\W+(\w+\W+){0,2}hijack|hijacked (account|package|maintainer)|"
                           r"account takeover|takeover of the maintainer|legitimate package (was|has been)|계정\s*탈취|패키지\s*탈취", re.I)
SCOPE_RE = re.compile(r"^@[^/]+/")
TAIL_RE = re.compile(r"([-_.]?(v?\d+([.-]\d+)*|latest|beta|alpha|test|dev|pro|new))+$", re.I)


def _norm(n):
    return re.sub(r"[-_.]+", "-", n.lower())


def family_key(name):
    base = SCOPE_RE.sub("", (name or "").lower())
    stripped = TAIL_RE.sub("", base)
    return stripped or base


def _dist_le(a, b, k):
    """Damerau-Levenshtein distance <= k (k small), without building the full table when lengths differ a lot."""
    if abs(len(a) - len(b)) > k:
        return False
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > k:
            return False
        prev2, prev = prev, cur
    return prev[-1] <= k


@functools.lru_cache(maxsize=8192)
def imitates(eco, name):
    """The well-known package this name imitates, or ""."""
    pop = POPULAR.get(eco)
    if not pop:
        return ""
    n = name.lower()
    if n in pop:
        return ""
    bare = SCOPE_RE.sub("", n)
    # "@evil/react" or "react-dom-" style: a scope or punctuation around a popular name
    if bare in pop and bare != n:
        return bare
    nn = _norm(bare)
    for p in _ORDERED[eco]:
        if p.startswith("@"):  # scoped names are only compared whole, or "react" would match "@emotion/react"
            continue
        pb_raw = p
        pb = _norm(pb_raw)
        if nn == pb:
            # PyPI treats "a_b" and "a-b" as the same project; npm does not
            if eco != "PyPI" and bare != pb_raw:
                return p
            continue
        if len(pb) < 4 or not (nn[0] == pb[0] or nn[-3:] == pb[-3:]):
            continue
        if _dist_le(nn, pb, 1 if len(pb) < 7 else 2):
            return p
    return ""


def classify(eco, name, text=""):
    """-> (kind, target)"""
    n = (name or "").lower()
    # the record text repeats the package name; a name like "x-hijack-poc" must not count as a hijack report
    prose = re.sub(re.escape(name), " ", text, flags=re.I) if name and text else (text or "")
    if n in POPULAR.get(eco, ()) or COMPROMISE_RE.search(prose):
        return "compromised", n if n in POPULAR.get(eco, ()) else ""
    t = imitates(eco, name or "")
    if t:
        return "typosquat", t
    return "other", ""


def mark_families(items, min_size=5):
    """Set it['fam'] on items whose (ecosystem, family_key) appears min_size+ times. Returns {(e, fam): count}."""
    # typosquats of the same package are one campaign, however their names are spelled
    key = lambda it: (it["e"], it.get("t") or family_key(it["n"]))
    counts = {}
    for it in items:
        if it.get("k") != "compromised":
            counts[key(it)] = counts.get(key(it), 0) + 1
    big = {k: c for k, c in counts.items() if c >= min_size}
    for it in items:
        if it.get("k") != "compromised" and key(it) in big:
            it["fam"] = key(it)[1]
    return big
