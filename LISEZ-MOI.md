# Service Maison Professionnel — projet à héberger

## Ce que contient le projet
- Page d'accueil publique (`index.html`) et espace connecté (`app.html`).
- Serveur Node.js + base SQLite : comptes (candidat, entreprise, particulier, admin), mots de passe chiffrés, sessions 7 jours, limitation des tentatives de connexion.
- Candidats avec recherche, offres, commandes, statuts, factures avec commission, missions d'intérim et statistiques (admin).

## Mise en ligne (la plus simple : Render, Railway ou un VPS)
1. Mets ce dossier sur GitHub.
2. Crée un service web (Node) qui lance `npm install` puis `npm start`, ou utilise le Dockerfile.
3. Ajoute les variables de `.env.example` (JWT_SECRET, ADMIN_EMAIL, ADMIN_PASSWORD).
4. Ajoute un **disque persistant** et mets `DB_PATH` sur ce disque, sinon la base est effacée à chaque redémarrage.
5. Relie ton nom de domaine (HTTPS est fourni par l'hébergeur).
6. Connecte-toi avec ADMIN_EMAIL pour accéder aux statistiques.

## Test sur ton ordinateur
    cp .env.example .env   (puis modifie les valeurs)
    npm install
    export $(cat .env | xargs) && npm start
    → http://localhost:3000

## Pas encore inclus
Paiements Orange Money / Inwi Money / carte (contrats avec les opérateurs requis), SMS, WhatsApp, emails, envoi de documents (CV, CIN), contrats PDF, formations, CRM, arabe/anglais, application mobile, sauvegardes automatiques.
