#!/usr/bin/env bash
# Branche de démonstration : ajoute de NOUVELLES failles. Ne jamais fusionner dans main.
set -euo pipefail
cd "$(dirname "$0")/.."
git diff --quiet && git diff --cached --quiet || { echo "Commiter d'abord vos changements"; exit 1; }
git checkout -b demo/vulnerable
cat > routes/demoDiagnostic.ts <<'TS'
import { type Request, type Response } from 'express'
import * as models from '../models/index'

export function demoDiagnostic () {
  return async (req: Request, res: Response) => {
    const [rows] = await models.sequelize.query(`SELECT * FROM Products WHERE name = '${String(req.query.name)}'`)
    res.json({ rows, calc: eval(String(req.query.calc)) }) // eslint-disable-line no-eval
  }
}
TS
# Faux jeton généré au hasard : aucun secret réel
token="ghp_$(LC_ALL=C tr -dc 'A-Za-z0-9' < <(head -c 4096 /dev/urandom) | cut -c1-36)"
echo "export const GITHUB_TOKEN = '$token'" > lib/demoConfig.ts
git add routes/demoDiagnostic.ts lib/demoConfig.ts
git commit --no-verify -m "demo: nouvelles failles volontaires"
echo "Pousser avec : git push -u origin demo/vulnerable"
