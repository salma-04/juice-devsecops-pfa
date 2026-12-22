# Juice Shop + chaîne DevSecOps

## 1. Créer et publier
```bash
bash setup.sh
cd ~/juice-devsecops
gh repo create juice-devsecops --public --source=. --push
```
GitHub peut bloquer le push (secrets factices de Juice Shop) : ouvrir le lien affiché, autoriser
(« used in tests »), puis relancer `git push -u origin main`.

## 2. Créer la baseline (l'état « avant »)
Le premier run est bloqué : c'est normal, garder une capture. Puis :
```bash
gh run download -n all-reports -D reports
python3 scripts/gate.py reports --write-baseline
git add security/baseline.json && git commit -m "Baseline de la dette existante" && git push
```

## 3. Démonstration
```bash
./scripts/demo_vulnerable.sh
git push -u origin demo/vulnerable    # gate bloqué
git checkout main                     # main reste vert
```

## 4. Voir l'application
```bash
docker build -t juice-devsecops:local .
docker compose -f deploy/compose.yml up -d --wait   # http://localhost:3000
```

## 5. Ensuite
Protéger `main`, mettre un relecteur sur l'environnement `production`, corriger quelques failles
(injection SQL dans routes/login.ts et routes/search.ts) et comparer les rapports avant/après.
La base de données est SQLite, intégrée à l'application.
