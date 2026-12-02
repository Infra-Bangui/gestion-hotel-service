FROM node:20-bookworm-slim

WORKDIR /srv
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund \
  && mkdir -p /srv/tess /tmp/mrz-cache \
  && node -e "fetch('https://cdn.jsdelivr.net/npm/@tesseract.js-data/eng/4.0.0_best_int/eng.traineddata.gz').then(async r=>{if(!r.ok) throw new Error(r.status); const b=Buffer.from(await r.arrayBuffer()); if(b[0]!==0x1f||b[1]!==0x8b) throw new Error('modele'); require('fs').writeFileSync('/srv/tess/eng.traineddata.gz', b);})" \
  && chown -R node:node /srv /tmp/mrz-cache

COPY server.mjs ./
ENV PORT=8290 \
    MRZ_LANG_PATH=/srv/tess \
    NODE_ENV=production

EXPOSE 8290
USER node
CMD ["node", "server.mjs"]
