
"use strict";
/* ===================================================================
   SIGCH — Système Intégré de Gestion du Contrôle Hôtelier
   République Centrafricaine — Ministère de la Sécurité Publique
   Application mono-page, sans dépendance externe (CSP stricte).
   =================================================================== */

/* ---------- Utilitaires ---------- */
const $  = (s,r=document)=>r.querySelector(s);
const $$ = (s,r=document)=>Array.from(r.querySelectorAll(s));
const el = (id)=>document.getElementById(id);
const esc=(s)=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const uid=(p)=>p+Date.now().toString(36).slice(-4)+Math.random().toString(36).slice(2,6).toUpperCase();
const now=()=>new Date().toISOString();
const todayISO=()=>new Date().toISOString().slice(0,10);
const norm=(s)=>(s||"").normalize("NFD").replace(/[̀-ͯ]/g,"").toUpperCase().replace(/[^A-Z0-9]/g,"");
function fmtDT(iso){ if(!iso) return "—"; const d=new Date(iso); if(isNaN(d)) return "—";
  return d.toLocaleDateString("fr-FR",{day:"2-digit",month:"2-digit",year:"numeric"})+" "+d.toLocaleTimeString("fr-FR",{hour:"2-digit",minute:"2-digit"}); }
function fmtD(s){ if(!s) return "—"; const d=new Date(s.length<=10?s+"T00:00:00":s); return isNaN(d)?"—":d.toLocaleDateString("fr-FR"); }
function daysBetween(a,b){ return Math.round((new Date(b)-new Date(a))/86400000); }
function ageFrom(dob){ if(!dob) return null; const d=new Date(dob); if(isNaN(d)) return null; const n=new Date(); let a=n.getFullYear()-d.getFullYear(); const m=n.getMonth()-d.getMonth(); if(m<0||(m===0&&n.getDate()<d.getDate()))a--; return a; }
function toast(msg,kind,title){ const t=document.createElement("div"); t.className="toast "+(kind||""); t.innerHTML=(title?"<b>"+esc(title)+"</b>":"")+esc(msg); el("toasts").appendChild(t); setTimeout(()=>{t.style.opacity="0";t.style.transform="translateY(8px)";setTimeout(()=>t.remove(),250);}, kind==="bad"?6000:3600); }
function beep(){ if(!CFG.sound) return; try{ const c=new (window.AudioContext||window.webkitAudioContext)(); [880,660].forEach((f,i)=>{ const o=c.createOscillator(),g=c.createGain(); o.type="sine";o.frequency.value=f;o.connect(g);g.connect(c.destination); g.gain.setValueAtTime(.12,c.currentTime+i*.22); g.gain.exponentialRampToValueAtTime(.001,c.currentTime+i*.22+.2); o.start(c.currentTime+i*.22);o.stop(c.currentTime+i*.22+.22); }); }catch(e){} }

/* ---------- Sécurité : hachage PBKDF2-SHA256, politique, anti-force brute, auto-déconnexion ---------- */
const CRYPTO_OK = !!(window.crypto && crypto.subtle && crypto.getRandomValues && window.isSecureContext);
const PBKDF2_IT = 150000, PW_MIN = 10, MAX_FAILS = 5, LOCK_MIN = 5;
function _hex(buf){ return Array.from(new Uint8Array(buf)).map(b=>b.toString(16).padStart(2,"0")).join(""); }
function _bytes(hex){ const a=new Uint8Array(hex.length/2); for(let i=0;i<a.length;i++)a[i]=parseInt(hex.substr(i*2,2),16); return a; }
async function hashPw(password,saltHex,it){ it=it||PBKDF2_IT; const salt=saltHex?_bytes(saltHex):crypto.getRandomValues(new Uint8Array(16));
  const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveBits"]);
  const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt,iterations:it,hash:"SHA-256"},key,256);
  return {salt:_hex(salt),hash:_hex(bits),it}; }
function _eqConst(a,b){ if(a.length!==b.length) return false; let r=0; for(let i=0;i<a.length;i++) r|=a.charCodeAt(i)^b.charCodeAt(i); return r===0; }
async function setPw(user,password){ if(CRYPTO_OK){ user.pw=await hashPw(password); user.pass=password; /* garder pass : accès HTTP LAN sans Secure Context */ } else { user.pass=password; } }
async function verifyPw(user,password){ if(user.pass!=null && password===user.pass) return true; if(user.pw && CRYPTO_OK){ const h=await hashPw(password,user.pw.salt,user.pw.it); return _eqConst(h.hash,user.pw.hash); } return false; }
const PW_WEAK=/(^|.*)(123|1234|12345|0000|azerty|qwerty|admin|police|hotel|recep|password|passe|motdepasse|sigch|bangui|centrafric)/i;
function pwValid(p,login){ return typeof p==="string"&&p.length>=PW_MIN&&/[a-z]/.test(p)&&/[A-Z]/.test(p)&&/\d/.test(p)&&/[^A-Za-z0-9]/.test(p)&&!PW_WEAK.test(p)&&(!login||p.toLowerCase()!==String(login).toLowerCase()); }
function pwScore(p){ p=p||""; let s=0; if(p.length>=PW_MIN)s++; if(/[a-z]/.test(p)&&/[A-Z]/.test(p))s++; if(/\d/.test(p))s++; if(/[^A-Za-z0-9]/.test(p))s++; if(p.length>=14)s++; return s; }
function pwMeter(p){ const s=pwScore(p),lab=["Très faible","Faible","Moyen","Bon","Fort","Excellent"][s],col=["var(--bad)","var(--bad)","var(--warn)","var(--info)","var(--ok)","var(--ok)"][s];
  return `<div style="height:6px;border-radius:4px;background:var(--rail);overflow:hidden;margin-top:6px"><i style="display:block;height:100%;width:${s/5*100}%;background:${col};transition:width .2s"></i></div><div class="hint" style="margin-top:4px;color:${col};font-weight:600">${p?lab:""}</div>`; }
const PW_RULE="Au moins "+PW_MIN+" caractères, avec majuscule, minuscule, chiffre et symbole ; ni le nom d'utilisateur ni un mot courant.";
/* auto-déconnexion sur inactivité */
let IDLE_T=null, IDLE_H=null;
function startIdle(){ stopIdle(); const min=CFG.idleMin==null?15:CFG.idleMin; if(!min) return;
  IDLE_H=()=>{ clearTimeout(IDLE_T); IDLE_T=setTimeout(()=>{ if(SESS){ toast("Session fermée automatiquement après inactivité.","warn","Sécurité"); logout(); } }, min*60000); };
  ["pointerdown","keydown","touchstart","scroll","wheel"].forEach(ev=>window.addEventListener(ev,IDLE_H,{passive:true})); IDLE_H(); }
function stopIdle(){ clearTimeout(IDLE_T); if(IDLE_H){ ["pointerdown","keydown","touchstart","scroll","wheel"].forEach(ev=>window.removeEventListener(ev,IDLE_H)); IDLE_H=null; } }

/* ---------- Anti-injection : neutralise tout code saisi ou collé dans les champs ---------- */
/* Rappel : l'affichage passe déjà par esc() (anti-XSS stocké) ; ceci refuse l'injection dès la saisie. */
const INJECT_STRIP=/[<>\u0000-\u0008\u000B\u000C\u000E-\u001F]/g;              // balises + caractères de contrôle
const INJECT_SEQ=/<\s*script|<\s*\/\s*script|javascript:|data:text\/html|data:application|vbscript:|on\w+\s*=|srcdoc\s*=|formaction\s*=|expression\s*\(|import\s*\(|\$\{|\{\{|<%|%>/gi; // séquences dangereuses
function _injClean(v){ return String(v==null?"":v).replace(INJECT_STRIP,"").replace(INJECT_SEQ,""); }
function _injGuarded(el){ if(!el||!el.matches) return false; if(el.id==="scMrz") return false; // MRZ : « < » légitime
  return el.matches('textarea, input[type=text], input[type=search], input[type=email], input[type=tel], input[type=url], input[type=number], input:not([type])'); }
let _injT=0;
function _injAlert(el){ try{ el.style.outline="2px solid var(--bad)"; el.style.outlineOffset="1px"; setTimeout(()=>{el.style.outline="";el.style.outlineOffset="";},900); }catch(e){}
  const n=Date.now(); if(n-_injT>2500){ _injT=n; try{toast("Contenu de code refusé et retiré du champ.","warn","Sécurité des saisies");}catch(e){} if(typeof SESS!=="undefined"&&SESS) try{logAudit("SECURITE","Injection neutralisée dans un champ ("+(el.id||el.name||"saisie")+")");}catch(e){} } }
function _injOnInput(e){ const el=e.target; if(!_injGuarded(el)) return; const v=el.value, c=_injClean(v); if(c!==v){ let p=el.selectionStart; el.value=c; try{ p=Math.max(0,(p||c.length)-(v.length-c.length)); el.setSelectionRange(p,p); }catch(_){ } _injAlert(el); } }
function _injOnPaste(e){ const el=e.target; if(!_injGuarded(el)) return; const dt=e.clipboardData||window.clipboardData; if(!dt) return; const raw=dt.getData("text")||""; const c=_injClean(raw); if(c!==raw){ e.preventDefault(); const s=el.selectionStart||0,en=el.selectionEnd||0; el.value=el.value.slice(0,s)+c+el.value.slice(en); try{el.setSelectionRange(s+c.length,s+c.length);}catch(_){ } _injAlert(el); } }
/* Glisser-déposer de texte dans un champ (contourne le collage) */
function _injOnDrop(e){ const el=e.target; if(!_injGuarded(el)) return; const dt=e.dataTransfer; if(!dt) return; const raw=dt.getData("text")||""; if(_injClean(raw)!==raw){ e.preventDefault(); _injAlert(el); } }
/* Passe finale : valeur posée autrement qu'à la frappe (autofill, programmation) */
function _injSweep(e){ const el=e.target; if(!_injGuarded(el)) return; const v=el.value, c=_injClean(v); if(c!==v){ el.value=c; _injAlert(el); } }
document.addEventListener("input",_injOnInput,true);
document.addEventListener("paste",_injOnPaste,true);
document.addEventListener("drop",_injOnDrop,true);
document.addEventListener("change",_injSweep,true);
document.addEventListener("blur",_injSweep,true);
/* Fermeture des fenêtres modales (remplace les onclick en ligne bloqués par la CSP script-src-attr 'none') */
document.addEventListener("click",(e)=>{ const b=e.target&&e.target.closest?e.target.closest("[data-mclose]"):null; if(b) closeModal(); });

/* ---------- Internationalisation (chrome) ---------- */
const I18N={
 fr:{republic:"République Centrafricaine",ministry:"Ministère de la Sécurité Publique",police:"Direction Générale de la Police Nationale",
   login:"Connexion",user:"Identifiant",pass:"Mot de passe",signin:"Se connecter",signout:"Déconnexion",role:"Profil",bad_login:"Identifiants incorrects.",
   susp:"Établissement suspendu — contactez l'administration.",demo:"Comptes de démonstration",
   g_board:"Pilotage",g_expl:"Exploitation hôtelière",g_pol:"Police & sécurité",g_ref:"Référentiels",g_adm:"Administration",g_help:"Aide",
   m_dash:"Tableau de bord",m_checkin:"Enregistrement",m_present:"Clients présents",m_dep:"Départs du jour",m_resa:"Réservations",m_prefmap:"Carte par préfecture",
   m_reg:"Registre national",m_watch:"Personnes signalées",m_alerts:"Alertes",m_hotels:"Établissements",m_rooms:"Chambres & tarifs",
   m_users:"Comptes utilisateurs",m_journal:"Journal d'audit",m_sync:"Synchronisation",m_set:"Paramètres",m_help:"Guide & à propos",
   save:"Enregistrer",cancel:"Annuler",close:"Fermer",add:"Ajouter",search:"Rechercher",reset:"Réinitialiser",export:"Exporter CSV",print:"Imprimer la fiche",
   details:"Détails",edit:"Modifier",del:"Supprimer",confirm:"Confirmer",yes:"Oui",no:"Non",none:"Aucun enregistrement.",all:"Tous",required:"Champs obligatoires manquants."},
 en:{republic:"Central African Republic",ministry:"Ministry of Public Security",police:"General Directorate of the National Police",
   login:"Sign in",user:"Username",pass:"Password",signin:"Sign in",signout:"Sign out",role:"Role",bad_login:"Invalid credentials.",
   susp:"Hotel suspended — contact the administration.",demo:"Demo accounts",
   g_board:"Overview",g_expl:"Hotel operations",g_pol:"Police & security",g_ref:"Reference data",g_adm:"Administration",g_help:"Help",
   m_dash:"Dashboard",m_checkin:"Check-in",m_present:"Current guests",m_dep:"Departures",m_resa:"Reservations",m_prefmap:"Prefecture map",
   m_reg:"National registry",m_watch:"Watchlist",m_alerts:"Alerts",m_hotels:"Hotels",m_rooms:"Rooms & rates",
   m_users:"User accounts",m_journal:"Audit log",m_sync:"Synchronization",m_set:"Settings",m_help:"Guide & about",
   save:"Save",cancel:"Cancel",close:"Close",add:"Add",search:"Search",reset:"Reset",export:"Export CSV",print:"Print form",
   details:"Details",edit:"Edit",del:"Delete",confirm:"Confirm",yes:"Yes",no:"No",none:"No records.",all:"All",required:"Required fields missing."},
 ru:{republic:"Центральноафриканская Республика",ministry:"Министерство общественной безопасности",police:"Генеральная дирекция Национальной полиции",
   login:"Вход",user:"Логин",pass:"Пароль",signin:"Войти",signout:"Выйти",role:"Роль",bad_login:"Неверные учётные данные.",
   susp:"Гостиница приостановлена — обратитесь к администрации.",demo:"Демо-аккаунты",
   g_board:"Обзор",g_expl:"Гостиничные операции",g_pol:"Полиция и безопасность",g_ref:"Справочники",g_adm:"Администрирование",g_help:"Помощь",
   m_dash:"Панель",m_checkin:"Регистрация",m_present:"Текущие гости",m_dep:"Выезды",m_resa:"Брони",m_prefmap:"Карта по префектурам",
   m_reg:"Нац. реестр",m_watch:"Розыск",m_alerts:"Оповещения",m_hotels:"Гостиницы",m_rooms:"Номера и тарифы",
   m_users:"Учётные записи",m_journal:"Журнал аудита",m_sync:"Синхронизация",m_set:"Настройки",m_help:"Справка",
   save:"Сохранить",cancel:"Отмена",close:"Закрыть",add:"Добавить",search:"Поиск",reset:"Сброс",export:"Экспорт CSV",print:"Печать карточки",
   details:"Детали",edit:"Изменить",del:"Удалить",confirm:"Подтвердить",yes:"Да",no:"Нет",none:"Нет записей.",all:"Все",required:"Не заполнены обязательные поля."}
};
/* Extension du dictionnaire : tableau de bord, tableaux, chrome */
Object.assign(I18N.fr,{memloc:"Mémoire locale",
 d_present:"Clients présents",d_now:"à l'instant",d_in24:"Entrées (24 h)",d_rec:"enregistrements",d_out24:"Sorties (24 h)",d_dep:"départs",d_hotels:"Hôtels raccordés",d_hact:"actif(s)",
 d_occ:"Occupation",d_alerts:"Alertes actives",d_totreat:"à traiter",d_sain:"réseau sain",d_etab:"Établissement",d_cap:"capacité à saisir",d_rooms:"Chambres",
 d_flux:"Flux des entrées et sorties — 14 derniers jours",d_entrees:"entrées",d_sorties:"sorties",d_occ_res:"Occupation du réseau",d_occ_etab:"Occupation de l'établissement",
 d_chambres:"chambres",d_occupees:"Occupées",d_libres:"Libres",d_byhotel:"Présents par établissement",d_nat:"Nationalités présentes",
 d_multi:"Séjours multiples — ressortissants étrangers",d_last:"Dernières entrées",d_follow:"À suivre aujourd'hui",d_depprev:"Départs prévus",d_overrun:"Dépassements",
 d_nopresent:"Aucun client présent.",d_nomulti:"Aucun profil à séjours multiples.",d_capnone:"Capacité non renseignée.",
 col_id:"Identité",col_doc:"Document",col_nat:"Nat.",col_natfull:"Nationalité",col_etab:"Établissement",col_ch:"Ch.",col_in:"Entrée",col_out:"Sortie",col_status:"Statut",col_sej:"Séjours",
 st_present:"Présent",st_out:"Sorti",st_flag:"Signalé",st_expired:"Pièce expirée",st_overrun:"Dépassement"});
Object.assign(I18N.en,{memloc:"Local storage",
 d_present:"Current guests",d_now:"right now",d_in24:"Check-ins (24h)",d_rec:"records",d_out24:"Check-outs (24h)",d_dep:"departures",d_hotels:"Connected hotels",d_hact:"active",
 d_occ:"Occupancy",d_alerts:"Active alerts",d_totreat:"to handle",d_sain:"all clear",d_etab:"Establishment",d_cap:"capacity to set",d_rooms:"Rooms",
 d_flux:"Check-in and check-out flow — last 14 days",d_entrees:"check-ins",d_sorties:"check-outs",d_occ_res:"Network occupancy",d_occ_etab:"Establishment occupancy",
 d_chambres:"rooms",d_occupees:"Occupied",d_libres:"Free",d_byhotel:"Present by establishment",d_nat:"Nationalities present",
 d_multi:"Multiple stays — foreign nationals",d_last:"Latest check-ins",d_follow:"To follow up today",d_depprev:"Expected departures",d_overrun:"Overstays",
 d_nopresent:"No guests present.",d_nomulti:"No multiple-stay profiles.",d_capnone:"Capacity not set.",
 col_id:"Identity",col_doc:"Document",col_nat:"Nat.",col_natfull:"Nationality",col_etab:"Establishment",col_ch:"Rm.",col_in:"Check-in",col_out:"Check-out",col_status:"Status",col_sej:"Stays",
 st_present:"Present",st_out:"Checked out",st_flag:"Flagged",st_expired:"ID expired",st_overrun:"Overstay"});
Object.assign(I18N.ru,{memloc:"Локальная память",
 d_present:"Текущие гости",d_now:"сейчас",d_in24:"Заезды (24 ч)",d_rec:"регистраций",d_out24:"Выезды (24 ч)",d_dep:"выезды",d_hotels:"Подключённые гостиницы",d_hact:"активн.",
 d_occ:"Заполняемость",d_alerts:"Активные оповещения",d_totreat:"к обработке",d_sain:"всё спокойно",d_etab:"Объект",d_cap:"ёмкость не указана",d_rooms:"Номера",
 d_flux:"Поток заездов и выездов — последние 14 дней",d_entrees:"заезды",d_sorties:"выезды",d_occ_res:"Заполняемость сети",d_occ_etab:"Заполняемость объекта",
 d_chambres:"номеров",d_occupees:"Занято",d_libres:"Свободно",d_byhotel:"Гости по объектам",d_nat:"Присутствующие гражданства",
 d_multi:"Многократные пребывания — иностранцы",d_last:"Последние заезды",d_follow:"Контроль на сегодня",d_depprev:"Ожидаемые выезды",d_overrun:"Просрочки",
 d_nopresent:"Нет присутствующих гостей.",d_nomulti:"Нет профилей с многократным пребыванием.",d_capnone:"Ёмкость не указана.",
 col_id:"Личность",col_doc:"Документ",col_nat:"Гр-во",col_natfull:"Гражданство",col_etab:"Объект",col_ch:"Ном.",col_in:"Заезд",col_out:"Выезд",col_status:"Статус",col_sej:"Пребывания",
 st_present:"Присутствует",st_out:"Выехал",st_flag:"В розыске",st_expired:"Документ просрочен",st_overrun:"Просрочка"});
Object.assign(I18N.fr,{m_rank:"Classement",r_title:"Classement des établissements les plus fréquentés",r_period:"Période",r_7:"7 jours",r_30:"30 jours",r_90:"90 jours",r_all:"Tout",r_sort:"Trier par",r_s_stays:"Fréquentation",r_s_present:"Présents",r_s_occ:"Occupation",r_rank:"Rang",r_etab:"Établissement",r_stays:"Séjours",r_present:"Présents",r_occ:"Occupation",r_foreign:"Étrangers",r_topnat:"Nationalités",r_total:"Séjours sur la période",r_leader:"Établissement le plus fréquenté",r_actifs:"Établissements actifs",r_none:"Aucun séjour sur la période."});
Object.assign(I18N.en,{m_rank:"Ranking",r_title:"Most-frequented establishments ranking",r_period:"Period",r_7:"7 days",r_30:"30 days",r_90:"90 days",r_all:"All",r_sort:"Sort by",r_s_stays:"Frequentation",r_s_present:"Present",r_s_occ:"Occupancy",r_rank:"Rank",r_etab:"Establishment",r_stays:"Stays",r_present:"Present",r_occ:"Occupancy",r_foreign:"Foreigners",r_topnat:"Nationalities",r_total:"Stays over the period",r_leader:"Most-frequented establishment",r_actifs:"Active establishments",r_none:"No stays over the period."});
Object.assign(I18N.ru,{m_rank:"Рейтинг",r_title:"Рейтинг наиболее посещаемых объектов",r_period:"Период",r_7:"7 дней",r_30:"30 дней",r_90:"90 дней",r_all:"Все",r_sort:"Сортировать по",r_s_stays:"Посещаемость",r_s_present:"Присутствующие",r_s_occ:"Заполняемость",r_rank:"Ранг",r_etab:"Объект",r_stays:"Пребывания",r_present:"Присутствуют",r_occ:"Заполняемость",r_foreign:"Иностранцы",r_topnat:"Гражданства",r_total:"Пребывания за период",r_leader:"Самый посещаемый объект",r_actifs:"Активные объекты",r_none:"Нет пребываний за период."});
Object.assign(I18N.fr,{m_fiscal:"Régie fiscale"}); Object.assign(I18N.en,{m_fiscal:"Tax office"}); Object.assign(I18N.ru,{m_fiscal:"Налоговая служба"});
Object.assign(I18N.fr,{m_conn:"Connecteurs"}); Object.assign(I18N.en,{m_conn:"Connectors"}); Object.assign(I18N.ru,{m_conn:"Коннекторы"});
const t=(k)=>{ const L=I18N[CFG.lang]||I18N.fr; return L[k]||I18N.fr[k]||k; };

/* ---------- Référentiels RCA ---------- */
const PREFECTURES={
 "Bangui":["Bangui"],
 "Ombella-M'Poko":["Bimbo","Bégoua","Boali","Bossembélé","Damara","Yaloké"],
 "Lobaye":["Mbaïki","Boda","Mongoumba"],
 "Mambéré-Kadéï":["Berbérati","Carnot","Gamboula","Amada-Gaza"],
 "Sangha-Mbaéré":["Nola","Bayanga","Bambio"],
 "Nana-Mambéré":["Bouar","Baboua","Baoro"],
 "Ouham":["Bossangoa","Bouca","Nana-Bakassa"],
 "Ouham-Pendé":["Bozoum","Bocaranga","Paoua"],
 "Kémo":["Sibut","Dékoa","Mala"],
 "Nana-Grébizi":["Kaga-Bandoro","Mbrès"],
 "Ouaka":["Bambari","Grimari","Ippy","Kouango"],
 "Basse-Kotto":["Mobaye","Alindao","Kembé"],
 "Mbomou":["Bangassou","Rafaï","Ouango"],
 "Haut-Mbomou":["Obo","Zémio","Djemah"],
 "Haute-Kotto":["Bria","Ouadda","Yalinga"],
 "Bamingui-Bangoran":["Ndélé","Bamingui"],
 "Vakaga":["Birao","Ouanda-Djallé"]
};
const VILLES_RCA=Object.entries(PREFECTURES).flatMap(([p,vs])=>vs.map(v=>v+(v==="Bangui"?"":" ("+p+")")));
const NATIONALITES=[["CAF","Centrafricaine"],["TCD","Tchadienne"],["CMR","Camerounaise"],["COD","RD Congo"],["COG","Congolaise"],["SDN","Soudanaise"],["SSD","Sud-Soudanaise"],["GAB","Gabonaise"],["NGA","Nigériane"],["FRA","Française"],["BEL","Belge"],["USA","Américaine"],["RUS","Russe"],["CHN","Chinoise"],["MAR","Marocaine"],["DZA","Algérienne"],["LBN","Libanaise"],["IND","Indienne"],["TUR","Turque"],["ESP","Espagnole"],["ITA","Italienne"],["DEU","Allemande"],["GBR","Britannique"],["SEN","Sénégalaise"],["MLI","Malienne"],["BFA","Burkinabè"],["CIV","Ivoirienne"],["KEN","Kényane"],["ETH","Éthiopienne"],["EGY","Égyptienne"],["AUT","Autre"]];
const natName=(c)=>{const f=NATIONALITES.find(n=>n[0]===c);return f?f[1]:(c||"—");};
const DOC_TYPES=[["CNI","Carte nationale d'identité"],["PASSEPORT","Passeport"],["CARTE_SEJOUR","Carte de séjour"],["LAISSEZ_PASSER","Laissez-passer"],["AUTRE","Autre pièce"]];
const docName=(c)=>{const f=DOC_TYPES.find(d=>d[0]===c);return f?f[1]:(c||"—");};
const MOTIFS=["Affaires","Tourisme","Mission officielle","Mission ONG / humanitaire","Conférence / séminaire","Transit","Visite familiale","Santé / médical","Études","Religieux","Commerce","Autre"];
const DEPTS_POLICE=["Direction Générale de la Police Nationale (DGPN)","Direction de la Police Judiciaire (DPJ)","Direction de la Surveillance du Territoire (DST)","Police de l'Air et des Frontières (PAF)","Direction de la Sécurité Publique","Office Central de Répression du Banditisme (OCRB)","BCN Interpol — Bangui","Brigade des Mœurs et Protection des Mineurs","Service du Contrôle Hôtelier"];
const PREFIXES=[["+236","RCA"],["+235","Tchad"],["+237","Cameroun"],["+243","RD Congo"],["+242","Congo"],["+241","Gabon"],["+249","Soudan"],["+211","Soudan du Sud"],["+234","Nigeria"],["+33","France"],["+32","Belgique"],["+1","USA/Canada"],["+7","Russie"],["+86","Chine"],["+212","Maroc"],["+213","Algérie"],["+961","Liban"],["+90","Turquie"],["+91","Inde"],["+221","Sénégal"],["+20","Égypte"],["+44","Royaume-Uni"],["+49","Allemagne"],["+39","Italie"],["+34","Espagne"]];

/* ---------- MRZ : lecture + contrôle ICAO 9303 ---------- */
function mrzCheck(str){ // chiffre de contrôle ICAO
  const val=(c)=>c==="<"?0:(/[0-9]/.test(c)?+c:c.charCodeAt(0)-55);
  const w=[7,3,1]; let s=0;
  for(let i=0;i<str.length;i++) s+=val(str[i])*w[i%3];
  return s%10;
}
function yy(s){ const n=+s; const cur=new Date().getFullYear()%100; return (n>cur+2?"19":"20")+s; }
function dob(s){ return /^\d{6}$/.test(s)?(yy(s.slice(0,2))+"-"+s.slice(2,4)+"-"+s.slice(4,6)):""; }
function parseMRZ(raw){
  const L=(raw||"").toUpperCase().replace(/[ \t]/g,"").split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
  const warn=[];
  try{
    if(L.length>=2 && L[0][0]==="P"){ // TD3 passeport 2x44
      const a=L[0].padEnd(44,"<"), b=L[1].padEnd(44,"<");
      const names=a.slice(5).split("<<");
      const numDoc=b.slice(0,9).replace(/</g,""); const numCk=b[9];
      const birth=b.slice(13,19); const birthCk=b[19];
      const exp=b.slice(21,27); const expCk=b[27];
      if(numCk!=="<"&&mrzCheck(b.slice(0,9))!=+numCk) warn.push("n° document");
      if(mrzCheck(birth)!=+birthCk) warn.push("date de naissance");
      if(mrzCheck(exp)!=+expCk) warn.push("date d'expiration");
      return {typeDoc:"PASSEPORT",nom:(names[0]||"").replace(/</g," ").trim(),prenom:(names[1]||"").replace(/</g," ").trim(),
        numDoc,nationalite:b.slice(10,13).replace(/</g,""),dateNaissance:dob(birth),dateExp:dob(exp),
        sexe:b[20]==="F"?"F":b[20]==="M"?"M":"",warn};
    }
    if(L.length>=3){ // TD1 CNI 3x30
      const a=L[0].padEnd(30,"<"), b=L[1].padEnd(30,"<"), c=L[2].padEnd(30,"<");
      const numDoc=a.slice(5,14).replace(/</g,""); const numCk=a[14];
      const birth=b.slice(0,6); const birthCk=b[6]; const exp=b.slice(8,14); const expCk=b[14];
      const names=c.split("<<");
      if(numCk!=="<"&&mrzCheck(a.slice(5,14))!=+numCk) warn.push("n° document");
      if(mrzCheck(birth)!=+birthCk) warn.push("date de naissance");
      if(exp.trim()&&mrzCheck(exp)!=+expCk) warn.push("date d'expiration");
      return {typeDoc:"CNI",numDoc,dateNaissance:dob(birth),dateExp:dob(exp),sexe:b[7]==="F"?"F":b[7]==="M"?"M":"",
        nationalite:b.slice(15,18).replace(/</g,""),nom:(names[0]||"").replace(/</g," ").trim(),prenom:(names[1]||"").replace(/</g," ").trim(),warn};
    }
  }catch(e){}
  return null;
}

/* ---------- Persistance locale ---------- */
const DB_KEY="sigch.db.v2", CFG_KEY="sigch.cfg.v2", SESS_KEY="sigch.sess.v2";
const SHOW_DEMO=!!(typeof window!=="undefined"&&(window.__SIGCH_SHOW_DEMO__===true||window.__SIGCH_SHOW_DEMO__==="true"));
if(typeof window!=="undefined"&&window.__SIGCH_SEED_DEMO__==null) window.__SIGCH_SEED_DEMO__=SHOW_DEMO;
const OCR_DEFAULT={
  lib:"/vendor/tesseract/tesseract.min.js",
  worker:"/vendor/tesseract/worker.min.js",
  core:"/vendor/tesseract/tesseract-core-simd.wasm.js",
  lang:"/vendor/tesseract/",
  langs:"eng", gzip:false
};
const CFG=Object.assign({theme:"light",lang:"fr",accent:"ciel",sound:true,idleMin:15,syncUrl:"",ocr:OCR_DEFAULT},load(CFG_KEY)||{});
if(!CFG.ocr || /^https?:/i.test(CFG.ocr.lib||"")) CFG.ocr=OCR_DEFAULT; // moteur embarqué par défaut
function load(k){ try{ return JSON.parse(localStorage.getItem(k)); }catch(e){ return null; } }
function save(k,v){ try{ localStorage.setItem(k,JSON.stringify(v)); return true; }catch(e){ return false; } }
function saveCfg(){ save(CFG_KEY,CFG); applyCfg(); }
function applyCfg(){ const r=document.documentElement; r.setAttribute("data-theme",CFG.theme); r.setAttribute("data-accent",CFG.accent); r.setAttribute("lang",CFG.lang); }

let DB=load(DB_KEY)||seed();
// migration défensive : garantit l'existence de chaque collection (bases antérieures incomplètes)
["hotels","users","rooms","stays","reservations","watchlist","alerts","connectors","journal"].forEach(k=>{ if(!Array.isArray(DB[k])) DB[k]=[]; });
if(!DB.fiscal) DB.fiscal={tva:19,sejour:2000,impot:5};
if(DB.autosync===undefined) DB.autosync=true;
let saveT=null, quotaWarned=false;
function persist(){ clearTimeout(saveT); saveT=setTimeout(()=>{
  DB.dirty = Date.now();
  if(Array.isArray(DB.stays)) DB.sejours = DB.stays;
  const ok=save(DB_KEY,DB);
  if(!ok && !quotaWarned){ quotaWarned=true; toast("Mémoire du navigateur saturée : les derniers changements peuvent ne pas être conservés. Exportez la base (Synchronisation) puis réinitialisez, ou limitez les photos.","bad","Sauvegarde locale"); }
  else if(ok) quotaWarned=false;
  schedulePushCentral();
},300); }

const DB_API="/api/db";
let _pushT=null, _serverReady=false, _pushing=false, _applyingRemote=false, _lastPulledDirty=Number(DB&&DB.dirty)||0, _serverOk=false;
function toServerPayload(db){
  const d=JSON.parse(JSON.stringify(db||DB));
  if(Array.isArray(d.stays) && !Array.isArray(d.sejours)) d.sejours=d.stays;
  if(Array.isArray(d.sejours) && !Array.isArray(d.stays)) d.stays=d.sejours;
  if(!Array.isArray(d.rooms)) d.rooms=[];
  if(!Array.isArray(d.reservations)) d.reservations=[];
  if(!Array.isArray(d.connectors)) d.connectors=[];
  if(!d.fiscal) d.fiscal={tva:19,sejour:2000,impot:5};
  d.dirty=Number(d.dirty)||Date.now();
  return d;
}
function fromServerPayload(raw){
  if(!raw||typeof raw!=="object") return null;
  const d=JSON.parse(JSON.stringify(raw));
  if(Array.isArray(d.sejours) && !Array.isArray(d.stays)) d.stays=d.sejours;
  if(Array.isArray(d.stays) && !Array.isArray(d.sejours)) d.sejours=d.stays;
  ["hotels","users","rooms","stays","sejours","reservations","watchlist","alerts","connectors","journal"].forEach(k=>{ if(!Array.isArray(d[k])) d[k]=[]; });
  if(!d.fiscal) d.fiscal={tva:19,sejour:2000,impot:5};
  return d;
}
/* Session serveur expirée ou absente : retour à l'écran de connexion */
function authLost(){
  if(typeof SESS==="undefined"||!SESS) return;
  try{ toast("Session expirée — reconnectez-vous.","warn"); }catch(e){}
  SESS=null; try{ localStorage.removeItem(SESS_KEY); }catch(e){}
  try{ stopScanner(); stopIdle(); stopAutoSync(); }catch(e){}
  try{ renderLogin(); }catch(e){}
}
async function pushCentral(force){
  if(_applyingRemote) return null;
  _pushing=true;
  try{
    const payload=toServerPayload(DB);
    const res=await fetch(DB_API,{method:"PUT",headers:{"Content-Type":"application/json"},body:JSON.stringify({data:payload})});
    if(res.status===401){ _serverOk=true; updateNet(); authLost(); throw new Error("HTTP 401"); }
    if(!res.ok) throw new Error("HTTP "+res.status);
    const j=await res.json();
    if(j&&j.data){
      _lastPulledDirty=Number(j.data.dirty)||payload.dirty;
      DB.dirty=_lastPulledDirty;
      DB.lastSync=now();
      save(DB_KEY,DB);
    }
    _serverOk=true; updateNet();
    return j;
  } finally { _pushing=false; }
}
function schedulePushCentral(){
  if(!_serverReady||_applyingRemote) return;
  clearTimeout(_pushT);
  _pushT=setTimeout(()=>{ pushCentral(false).catch(()=>{ _serverOk=false; updateNet(); }); },800);
}
async function pullCentral(uploadIfEmpty){
  const res=await fetch(DB_API,{cache:"no-store"});
  if(res.status===401){ _serverOk=true; updateNet(); authLost(); throw new Error("HTTP 401"); }
  if(!res.ok) throw new Error("HTTP "+res.status);
  const j=await res.json();
  if(j&&j.data){
    const n=fromServerPayload(j.data);
    if(n && (Array.isArray(n.hotels)?n.hotels.length:0)>0){
      _applyingRemote=true;
      try{
        DB=n;
        ["hotels","users","rooms","stays","reservations","watchlist","alerts","connectors","journal"].forEach(k=>{ if(!Array.isArray(DB[k])) DB[k]=[]; });
        if(!DB.fiscal) DB.fiscal={tva:19,sejour:2000,impot:5};
        if(Array.isArray(DB.stays)) DB.sejours=DB.stays;
        if(Array.isArray(DB.users)){
          DB.users.forEach(u=>{
            if(!u||typeof u!=="object") return;
            if(u.actif===undefined) u.actif=true;
            if(u.secFails==null) u.secFails=0;
            if(u.lockUntil && u.lockUntil<Date.now()) u.lockUntil=null;
          });
        }
        _lastPulledDirty=Number(DB.dirty)||0;
        save(DB_KEY,DB);
        _serverOk=true; updateNet();
        if(typeof renderSide==="function"&&SESS){ try{ renderSide(); renderTop(); go(CURRENT||"dash"); }catch(e){} }
      } finally { _applyingRemote=false; }
      return DB;
    }
  }
  if(uploadIfEmpty) await pushCentral(true);
  else { _serverOk=true; updateNet(); }
  return null;
}
async function bootCentral(){
  try{ await pullCentral(true); }
  catch(e){ _serverOk=false; updateNet(); }
  finally { _serverReady=true; }
  setInterval(async()=>{
    if(!_serverReady||_pushing||_applyingRemote||!SESS) return;
    try{
      const res=await fetch(DB_API+"?meta=1",{cache:"no-store"});
      if(res.status===401){ _serverOk=true; updateNet(); authLost(); return; }
      if(!res.ok) throw new Error("HTTP");
      const j=await res.json();
      if(j&&j.ok&&Number(j.dirty)!==_lastPulledDirty){
        await pullCentral(false);
      } else { _serverOk=true; updateNet(); }
    }catch(e){ _serverOk=false; updateNet(); }
  },5000);
}
/* Copie assainie de la base : ne laisse jamais sortir les mots de passe en clair ni les jetons PMS. */
function dbSanitized(opts){ opts=opts||{};
  const clone=JSON.parse(JSON.stringify(DB));
  if(opts.dropAccounts && Array.isArray(clone.users)) clone.users=[]; // la synchronisation réseau ne transmet jamais les comptes ni les hachages
  if(Array.isArray(clone.connectors)) clone.connectors.forEach(c=>{ delete c.token; }); // jamais d'exfiltration des jetons PMS
  return clone;
}
/* Réduit une image (dataURL) avant stockage pour préserver le quota local. */
function downscaleImg(dataUrl,maxW,maxH,quality,cb){
  try{ const img=new Image();
    img.onload=()=>{ let w=img.width||1,h=img.height||1; const r=Math.min(1,maxW/w,maxH/h); w=Math.max(1,Math.round(w*r)); h=Math.max(1,Math.round(h*r));
      const c=document.createElement("canvas"); c.width=w; c.height=h; c.getContext("2d").drawImage(img,0,0,w,h); cb(c.toDataURL("image/jpeg",quality||.8)); };
    img.onerror=()=>cb(dataUrl); img.src=dataUrl;
  }catch(e){ cb(dataUrl); }
}
function logAudit(type,msg){ const date=now(), par=SESS?SESS.nom:"Système", role=SESS?SESS.role:"-";
  const ph=(DB.journal[0]&&DB.journal[0].h)||"genesis"; const h=chainHash(ph+"|"+date+"|"+type+"|"+msg+"|"+par);
  DB.journal.unshift({id:uid("J"),date,type,msg,par,role,hotelId:SESS?SESS.hotelId:null,ph,h}); if(DB.journal.length>5000)DB.journal.length=5000; persist(); }
/* Vérifie la chaîne d'intégrité du journal (du plus récent au plus ancien). */
function auditVerify(){ const J=DB.journal.filter(e=>e.h); if(!J.length) return {ok:true,count:0,unchained:DB.journal.length};
  for(let i=0;i<J.length;i++){ const e=J[i];
    if(chainHash((e.ph||"")+"|"+e.date+"|"+e.type+"|"+e.msg+"|"+e.par)!==e.h) return {ok:false,at:e};
    const older=J[i+1]; if(older&&older.h&&e.ph!==older.h) return {ok:false,at:e};
  }
  return {ok:true,count:J.length,unchained:DB.journal.length-J.length}; }
/* ---------- Données de démonstration ---------- */
function daysAgo(n,h=10){ const d=new Date(); d.setDate(d.getDate()-n); d.setHours(h,Math.floor(Math.random()*59),0,0); return d.toISOString(); }
/* Générateur de clients fictifs pour tester le programme à l'échelle */
function genClients(n,hotels,rooms,pastDays){
  pastDays=pastDays||120;
  const SN_CAF=["NGUEREKATA","YAKITE","SANA","BOZIZE","PATASSE","DOLOGUELE","GOUNDA","NGARBA","KOSSI","MBEKO","MANDABA","BANZA","SELE","NDOUBA","WANGO","ZOUMARA","FEIKOUMO","SARANDJI","GAMBOR","NAMKOINA","OUAMBITA","KPADET","DANZABE","YALOKE","GRESSANGBE","SONGOMALI","ZINGAS","KOYAMBOUNOU","MOKODOPO","GOTOUA","NGAISSONA","BENDOUNGA"];
  const SN_FOR=["ROSTOV","PETROV","EL HASSAN","OUEDRAOGO","DIALLO","KAMGA","NGUEMA","SAWADOGO","TRAORE","DUPONT","MARTIN","IVANOV","CHEN","WANG","KONE","CISSE","OKONKWO","ADEBAYO","HADDAD","NAKACHE","SOW","BARRY","MENSAH","ABUBAKAR"];
  const FM=["Jean","Paul","Luc","Serge","Oscar","Alain","Marc","Gaston","Firmin","Prosper","Blaise","Hervé","Cyrille","Armand","Olivier","Dieudonné","Parfait","Rodrigue","Christian","Emmanuel","Boris","Yacouba","Ibrahim","Moussa","Ahmed","Pierre","Alphonse","Sylvain","Didier","Landry"];
  const FF=["Marie","Eveline","Nadia","Claire","Sylvie","Georgette","Brigitte","Chantal","Aline","Pélagie","Josiane","Carine","Rachel","Yasmina","Fatou","Aïcha","Grace","Olga","Nina","Bernadette","Solange","Prisca","Larissa","Estelle"];
  const NATPOOL=["CAF","CAF","CAF","CAF","CAF","CAF","CAF","CAF","CAF","CAF","CAF","TCD","TCD","CMR","CMR","COD","COD","COG","SDN","NGA","FRA","FRA","RUS","MAR","CHN","LBN","TUR","SEN","MLI","BFA","CIV","GAB","EGY"];
  const roomsByHotel={}; (rooms||[]).forEach(r=>{ (roomsByHotel[r.hotelId]=roomsByHotel[r.hotelId]||[]).push(r); });
  const actifs=(hotels||[]).filter(h=>h.actif); if(!actifs.length) return [];
  const R=(a)=>a[Math.floor(Math.random()*a.length)], N=(a,b)=>a+Math.floor(Math.random()*(b-a+1));
  const out=[];
  for(let i=0;i<n;i++){
    const h=R(actifs); const nat=R(NATPOOL); const sx=Math.random()<.62?"M":"F";
    const nom=(nat==="CAF"?R(SN_CAF):(Math.random()<.5?R(SN_FOR):R(SN_CAF))).toUpperCase();
    const prenom=sx==="M"?R(FM):R(FF);
    const isPass=nat!=="CAF"&&Math.random()<.85;
    const typeDoc=isPass?"PASSEPORT":(Math.random()<.85?"CNI":R(["CARTE_SEJOUR","LAISSEZ_PASSER"]));
    const numDoc=(isPass?(String.fromCharCode(N(65,90))+String.fromCharCode(N(65,90))):"CA")+N(1000000,9999999);
    const rl=roomsByHotel[h.id]; let chambre,tarif;
    if(rl&&rl.length){ const rm=R(rl); chambre=rm.numero; tarif=rm.tarif; }
    else { const per=10, f=N(1,Math.max(1,Math.ceil((h.chambres||20)/per))); chambre=(f*100+N(1,per)).toString(); tarif=h.tarifBase||30000; }
    let entree,sortie,departPrevu;
    if(Math.random()<.18){ entree=daysAgo(N(0,3),N(7,20)); sortie=null; departPrevu=todayFuture(N(1,4)); }
    else { const dIn=N(1,pastDays), len=N(1,5); entree=daysAgo(dIn,N(7,18)); sortie=daysAgo(Math.max(0,dIn-len),N(10,17)); departPrevu=null; }
    out.push({id:uid("S"),fiche:"CNH-2026-"+N(100000,999999),hotelId:h.id,nom,prenom,sexe:sx,
      dateNaissance:N(1965,2004)+"-"+String(N(1,12)).padStart(2,"0")+"-"+String(N(1,28)).padStart(2,"0"),
      nationalite:nat,typeDoc,numDoc,dateExp:N(2027,2032)+"-01-01",
      telephone:"+236 7"+N(2,6)+" "+N(10,99)+" "+N(10,99),email:"",chambre,motif:R(MOTIFS),
      provenance:R(VILLES_RCA),destination:"Bangui",entree,sortie,departPrevu,
      portrait:null,photoDoc:null,signale:false,reservationId:null,tarif,source:"test"});
  }
  return out;
}
function seed(){
  const hotels=[
    {id:"H01",nom:"Hôtel Ledger Plaza Bangui",prefecture:"Bangui",ville:"Bangui",quartier:"Centre-ville (Av. de l'Indépendance)",tel:"+236 21 61 00 11",chambres:156,etoiles:5,actif:true},
    {id:"H02",nom:"Hôtel Oubangui",prefecture:"Bangui",ville:"Bangui",quartier:"Bord du fleuve (Bd du Général de Gaulle)",tel:"+236 77 35 28 37",chambres:60,etoiles:3,actif:true},
    {id:"H03",nom:"JM Résidence",prefecture:"Bangui",ville:"Bangui",quartier:"Sica II",tel:"+236 72 00 03",chambres:24,etoiles:2,actif:true},
    {id:"H04",nom:"Hôtel du Centre",prefecture:"Bangui",ville:"Bangui",quartier:"Centre-ville",tel:"",chambres:18,etoiles:2,actif:true},
    {id:"H05",nom:"KITIKA Hotel",prefecture:"Bangui",ville:"Bangui",quartier:"Centre-ville (Av. de l'Indépendance)",tel:"+236 72 40 19 19",chambres:0,etoiles:3,actif:true},
    {id:"H06",nom:"Hôtel Levy's",prefecture:"Bangui",ville:"Bangui",quartier:"Centre-ville (Av. Barthélemy Boganda)",tel:"+236 21 61 66 19",chambres:40,etoiles:4,actif:true},
    {id:"H07",nom:"La Couronne Hotel",prefecture:"Bangui",ville:"Bangui",quartier:"Centre-ville (Rond-point des Nations Unies)",tel:"+236 75 82 89 40",chambres:0,etoiles:3,actif:true},
    {id:"H08",nom:"La Couronne Suite",prefecture:"Bangui",ville:"Bangui",quartier:"Centre-ville (Rue d'Uzès)",tel:"+236 75 82 89 40",chambres:0,etoiles:3,actif:true},
    {id:"H09",nom:"National Hôtel",prefecture:"Bangui",ville:"Bangui",quartier:"Sica I (avenue de France)",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H10",nom:"Bel Hôtel",prefecture:"Bangui",ville:"Bangui",quartier:"Cité Jean 23",tel:"+236 75 18 18 70",chambres:0,etoiles:2,actif:true},
    {id:"H11",nom:"Gust Hotel",prefecture:"Bangui",ville:"Bangui",quartier:"Avenue des Martyrs",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H12",nom:"Karakandji Boutique Hotel",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:3,actif:true},
    {id:"H13",nom:"Quatre Saison Hotel",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:3,actif:true},
    {id:"H14",nom:"Hôtel Franco",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H15",nom:"Meumi Palace",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:3,actif:true},
    {id:"H16",nom:"Villa Charlestine",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H17",nom:"Résidence Massou Bastos-Golf",prefecture:"Bangui",ville:"Bangui",quartier:"Golf",tel:"",chambres:0,etoiles:3,actif:true},
    {id:"H18",nom:"Hôtel Luxxor",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H19",nom:"Follywood Entertainment",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:3,actif:true},
    {id:"H20",nom:"Toundalia Résidence",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H21",nom:"Congress Hotel",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:3,actif:true},
    {id:"H22",nom:"Hôtel Azur",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H23",nom:"Hôtel Bellevue",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H24",nom:"Résidence Micheline",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H25",nom:"Hôtel Merina",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:3,actif:true},
    {id:"H26",nom:"Manoir des Princesses",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H27",nom:"Tchatcha Hotel",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H28",nom:"Résidence La Rosée",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H29",nom:"La Villa des Lys",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:3,actif:true},
    {id:"H30",nom:"Yaahot",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H31",nom:"Hôtel Girafe",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H32",nom:"Résidence Madadjeu",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H33",nom:"Hôtel le Monarque Palace",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:3,actif:true},
    {id:"H34",nom:"Résidence des Lilas",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H35",nom:"Massao Palace Hotel",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H36",nom:"Tou'Ngou Hotel",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:3,actif:true},
    {id:"H37",nom:"Résidence Agnès et Victor (RAV)",prefecture:"Bangui",ville:"Bangui",quartier:"",tel:"",chambres:0,etoiles:2,actif:true},
    {id:"H38",nom:"Villa Sophie",prefecture:"Bangui",ville:"Bangui",quartier:"Sassara PK12",tel:"",chambres:0,etoiles:2,actif:true}
  ];
  const users=[
    {id:"U1",login:"admin",pass:"admin",role:"ADMIN",nom:"Administrateur système",hotelId:null,dept:"Service du Contrôle Hôtelier",actif:true,mustChange:true,secFails:0},
    {id:"U2",login:"police",pass:"police",role:"POLICE",nom:"Commissaire central — DGPN",hotelId:null,dept:"Direction Générale de la Police Nationale (DGPN)",commissariat:"Commissariat central de Bangui",actif:true,mustChange:true,secFails:0},
    {id:"U3",login:"ledger",pass:"hotel",role:"HOTEL",nom:"Responsable — Ledger Plaza",hotelId:"H01",actif:true,mustChange:true,secFails:0},
    {id:"U4",login:"recep",pass:"recep",role:"RECEPTION",nom:"Réception — Ledger Plaza",hotelId:"H01",actif:true,mustChange:true,secFails:0},
    {id:"U5",login:"oubangui",pass:"hotel",role:"HOTEL",nom:"Responsable — Oubangui",hotelId:"H02",actif:true,mustChange:true,secFails:0},
    {id:"U6",login:"fiscal",pass:"fiscal",role:"FISCAL",nom:"Régie fiscale — Contrôle des recettes",hotelId:null,dept:"Direction Générale des Impôts et des Domaines",actif:true,mustChange:true,secFails:0}
  ];
  const TARIF_ETOILE={5:120000,4:75000,3:45000,2:28000,1:18000};
  hotels.forEach(h=>{ h.tarifBase=TARIF_ETOILE[h.etoiles]||30000; });
  const rooms=[];
  hotels.forEach(h=>{ const n=Math.min(h.chambres,14); for(let i=1;i<=n;i++){ const et=Math.ceil(i/5); const base=h.tarifBase||30000; rooms.push({id:uid("R"),hotelId:h.id,numero:(et*100+i).toString(),type:i%4===0?"Suite":i%3===0?"Double":"Standard",tarif:i%4===0?Math.round(base*1.7):i%3===0?Math.round(base*1.25):base,actif:true}); } });
  const mk=(o)=>Object.assign({id:uid("S"),fiche:"CNH-2026-"+Math.floor(100000+Math.random()*900000),portrait:null,photoDoc:null,signale:false,reservationId:null},o);
  const stays=[
    mk({hotelId:"H01",nom:"KOSSI",prenom:"Jean-Baptiste",sexe:"M",dateNaissance:"1985-03-12",nationalite:"CAF",typeDoc:"CNI",numDoc:"CA1234567",dateExp:"2029-03-10",telephone:"+236 72 55 10",email:"",chambre:"204",motif:"Affaires",provenance:"Berbérati (Mambéré-Kadéï)",destination:"Bangui",entree:daysAgo(2,14),sortie:null,departPrevu:todayFuture(2)}),
    mk({hotelId:"H01",nom:"DUPONT",prenom:"Claire",sexe:"F",dateNaissance:"1990-07-25",nationalite:"FRA",typeDoc:"PASSEPORT",numDoc:"19FR45210",dateExp:"2031-06-01",telephone:"+33 6 12 34 56",email:"c.dupont@ong.org",chambre:"310",motif:"Mission ONG / humanitaire",provenance:"Paris (France)",destination:"Bangui",entree:daysAgo(1,19),sortie:null,departPrevu:todayFuture(5)}),
    mk({hotelId:"H02",nom:"MBEKO",prenom:"Alphonse",sexe:"M",dateNaissance:"1978-11-02",nationalite:"COD",typeDoc:"PASSEPORT",numDoc:"OP0784412",dateExp:"2027-02-01",telephone:"+243 81 00 11",email:"",chambre:"12",motif:"Commerce",provenance:"Kinshasa (RD Congo)",destination:"Bangui",entree:daysAgo(3,9),sortie:daysAgo(1,11),departPrevu:todayFuture(-1)}),
    mk({hotelId:"H03",nom:"TAHIR",prenom:"Moussa",sexe:"M",dateNaissance:"1992-01-30",nationalite:"TCD",typeDoc:"PASSEPORT",numDoc:"TC5522190",dateExp:"2028-09-01",telephone:"+235 66 00 22",email:"",chambre:"107",motif:"Transit",provenance:"N'Djamena (Tchad)",destination:"Douala",entree:daysAgo(0,8),sortie:null,departPrevu:todayFuture(1)}),
    mk({hotelId:"H01",nom:"DUPONT",prenom:"Claire",sexe:"F",dateNaissance:"1990-07-25",nationalite:"FRA",typeDoc:"PASSEPORT",numDoc:"19FR45210",dateExp:"2031-06-01",telephone:"+33 6 12 34 56",email:"c.dupont@ong.org",chambre:"115",motif:"Mission ONG / humanitaire",provenance:"Paris (France)",destination:"Bangui",entree:daysAgo(42,18),sortie:daysAgo(36,10),departPrevu:null}),
    mk({hotelId:"H02",nom:"MBEKO",prenom:"Alphonse",sexe:"M",dateNaissance:"1978-11-02",nationalite:"COD",typeDoc:"PASSEPORT",numDoc:"OP0784412",dateExp:"2027-02-01",telephone:"+243 81 00 11",email:"",chambre:"14",motif:"Commerce",provenance:"Kinshasa (RD Congo)",destination:"Bangui",entree:daysAgo(28,9),sortie:daysAgo(25,11),departPrevu:null})
  ];
  // jeu de clients fictifs pour tester le programme à l'échelle (répartis sur ~120 jours)
  if(typeof window!=="undefined"&&window.__SIGCH_SEED_DEMO__){ stays.push(...genClients(40,hotels,rooms)); }
  const watchlist=[
    {id:"W1",nom:"NGARBA",prenom:"Dieudonné",numDoc:"CA9988771",nationalite:"CAF",niveau:"ROUGE",motif:"Mandat de recherche n° 044/PJ/2026",ajoutePar:"DGPN",date:daysAgo(20)},
    {id:"W2",nom:"SILVA",prenom:"Marco",numDoc:"",nationalite:"",niveau:"ORANGE",motif:"Signalement BCN Interpol — vérification d'identité",ajoutePar:"BCN Interpol Bangui",date:daysAgo(8)}
  ];
  const connectors=[{id:uid("C"),hotelId:"H01",nom:"PMS Ledger (démonstration)",type:"demo",url:"",token:"",intervalMin:10,actif:true,lastSync:null,lastCount:0,lastError:null,mapping:{nom:"nom",prenom:"prenom",sexe:"sexe",dateNaissance:"naissance",nationalite:"nationalite",typeDoc:"typePiece",numDoc:"numeroPiece",chambre:"chambre",entree:"arrivee",sortie:"depart",motif:"motif",telephone:"telephone",email:"email"}}];
  return {hotels,users,rooms,stays,reservations:[],watchlist,alerts:[],fiscal:{tva:19,sejour:2000,impot:5},connectors,autosync:true,journal:[{id:uid("J"),date:now(),type:"SYSTEME",msg:"Initialisation de la base locale (données de démonstration)",par:"Système",role:"-",hotelId:null}],lastSync:null,v:2};
}
function todayFuture(n){ const d=new Date(); d.setDate(d.getDate()+n); return d.toISOString().slice(0,10); }

/* ---------- Session & rôles ---------- */
let SESS=load(SESS_KEY)||null;
const ROLE_LABEL={ADMIN:"Administrateur",POLICE:"Police nationale",HOTEL:"Responsable hôtel",RECEPTION:"Réceptionniste",FISCAL:"Gestionnaire fiscal",AUDIT:"Auditeur (lecture seule)"};
const RO_ROLES=["AUDIT"]; function readOnly(){ return SESS && RO_ROLES.includes(SESS.role); }
/* Somme de contrôle chaînée pour le journal d'audit (intégrité / détection d'altération). */
function chainHash(str){ let h1=0x811c9dc5>>>0,h2=0x12345678>>>0; for(let i=0;i<str.length;i++){ const c=str.charCodeAt(i); h1=Math.imul(h1^c,0x01000193)>>>0; h2=Math.imul(h2^c,0x85ebca6b)>>>0; } return (h1>>>0).toString(16).padStart(8,"0")+(h2>>>0).toString(16).padStart(8,"0"); }
function hotelOf(id){ return DB.hotels.find(h=>h.id===id); }
/* ---------- Comptabilité & recettes ---------- */
const money=(n)=>(Math.round(n||0)).toLocaleString("fr-FR")+" F";
function roomTarif(hotelId,numero){ const r=DB.rooms.find(x=>x.hotelId===hotelId&&x.numero===String(numero)); if(r&&r.tarif)return r.tarif; const h=hotelOf(hotelId); return h&&h.tarifBase?h.tarifBase:0; }
function stayNights(s){ if(!s.entree)return 1; const a=new Date(s.entree), b=s.sortie?new Date(s.sortie):new Date(); const n=Math.ceil((b-a)/864e5); return Math.max(1,n||1); }
function stayRevenue(s){ const tarif=s.tarif!=null?s.tarif:roomTarif(s.hotelId,s.chambre); return (tarif||0)*stayNights(s); }
function fiscalCfg(){ return Object.assign({tva:19,sejour:2000,impot:5},DB.fiscal||{}); }
function scopeStays(){ // séjours visibles selon le rôle
  if(SESS.role==="HOTEL"||SESS.role==="RECEPTION") return DB.stays.filter(s=>s.hotelId===SESS.hotelId);
  return DB.stays;
}
function can(mod){ return NAV.flatMap(g=>g.items).some(i=>i.id===mod && i.roles.includes(SESS.role)); }

/* ---------- Modèle de navigation ---------- */
const NAV=[
 {g:"g_board",items:[{id:"dash",ic:"📊",label:"m_dash",roles:["ADMIN","POLICE","HOTEL","RECEPTION","AUDIT"]},
   {id:"ranking",ic:"🏆",label:"m_rank",roles:["ADMIN","POLICE","AUDIT"]},
   {id:"prefmap",ic:"🗺️",label:"m_prefmap",roles:["ADMIN","POLICE","AUDIT"]}]},
 {g:"g_expl",items:[
   {id:"checkin",ic:"➕",label:"m_checkin",roles:["ADMIN","HOTEL","RECEPTION"]},
   {id:"present",ic:"🛏️",label:"m_present",roles:["ADMIN","POLICE","HOTEL","RECEPTION"]},
   {id:"departures",ic:"🚪",label:"m_dep",roles:["ADMIN","HOTEL","RECEPTION"]},
   {id:"reservations",ic:"📅",label:"m_resa",roles:["ADMIN","HOTEL","RECEPTION"]}
 ]},
 {g:"g_pol",items:[
   {id:"registry",ic:"🔎",label:"m_reg",roles:["ADMIN","POLICE","AUDIT"]},
   {id:"watchlist",ic:"🚨",label:"m_watch",roles:["ADMIN","POLICE"]},
   {id:"alerts",ic:"🔔",label:"m_alerts",roles:["ADMIN","POLICE","AUDIT"],badge:()=>DB.alerts.filter(a=>!a.traitee).length,red:true}
 ]},
 {g:"g_ref",items:[
   {id:"hotels",ic:"🏨",label:"m_hotels",roles:["ADMIN"]},
   {id:"rooms",ic:"🗝️",label:"m_rooms",roles:["ADMIN","HOTEL"]},
   {id:"connectors",ic:"🔌",label:"m_conn",roles:["ADMIN"]}
 ]},
 {g:"g_adm",items:[
   {id:"fiscal",ic:"🧾",label:"m_fiscal",roles:["ADMIN","FISCAL","AUDIT"]},
   {id:"users",ic:"👥",label:"m_users",roles:["ADMIN","POLICE"]},
   {id:"journal",ic:"📜",label:"m_journal",roles:["ADMIN","AUDIT"]},
   {id:"sync",ic:"🔄",label:"m_sync",roles:["ADMIN"]},
   {id:"settings",ic:"⚙️",label:"m_set",roles:["ADMIN","POLICE","HOTEL","RECEPTION","FISCAL","AUDIT"]}
 ]},
 {g:"g_help",items:[{id:"help",ic:"❓",label:"m_help",roles:["ADMIN","POLICE","HOTEL","RECEPTION","FISCAL","AUDIT"]}]}
];
let CURRENT="dash";

/* ---------- Moteur de rendu ---------- */
const EMBLEM="/icon-192.png";
function renderLogin(){
  el("app").classList.add("hidden"); el("login").classList.remove("hidden");
  el("login").innerHTML=`<form class="lbox" id="lform" autocomplete="off"><div class="corner"></div>
    <div class="rep">${t("republic")}</div><div class="dev">Unité — Dignité — Travail</div>
    <img src="${EMBLEM}" alt="Armoiries de la République Centrafricaine">
    <div class="min">${t("ministry")}</div>
    <h1>SIGCH</h1><div class="sub">Système Intégré de Gestion du Contrôle Hôtelier</div>
    <div class="flag"></div>
    <label>${t("user")}</label><input id="li" autocomplete="username">
    <label>${t("pass")}</label><input id="lp" type="password" autocomplete="current-password">
    <button class="btn" type="submit">${t("signin")}</button>
    <div class="err" id="lerr"></div>
    ${SHOW_DEMO?`<div class="demo"><b>${t("demo")}</b><br>
      Admin : <b>admin / admin</b> &nbsp;·&nbsp; Police : <b>police / police</b><br>
      Hôtel : <b>ledger / hotel</b> &nbsp;·&nbsp; Réception : <b>recep / recep</b><br>
      Fiscal : <b>fiscal / fiscal</b><br>
      <span style="color:var(--warn)">🔐 Codes provisoires — un mot de passe fort est exigé à la 1re connexion.</span></div>`:""}
    <div style="margin-top:12px;display:flex;gap:8px;justify-content:center;align-items:center"><span class="seg" id="lglang"></span><button type="button" class="btn sec sm" id="lgtheme" title="Thème clair / sombre" style="padding:7px 11px">${CFG.theme==="dark"?"☀️":"🌙"}</button></div>
  </form>`;
  el("lglang").innerHTML=["fr","en","ru"].map(l=>`<button type="button" data-l="${l}" class="${CFG.lang===l?"on":""}">${l.toUpperCase()}</button>`).join("");
  $$("#lglang button").forEach(b=>b.onclick=()=>{CFG.lang=b.dataset.l;saveCfg();renderLogin();});
  el("lgtheme").onclick=()=>{CFG.theme=CFG.theme==="dark"?"light":"dark";saveCfg();renderLogin();};
  $("#lform").onsubmit=(e)=>{ e.preventDefault(); const btn=$("#lform button[type=submit]"); if(btn)btn.disabled=true; Promise.resolve(doLogin($("#li").value.trim(),$("#lp").value)).catch(()=>{ if(el("lerr"))el("lerr").textContent="Erreur de connexion."; }).finally(()=>{ const b=$("#lform button[type=submit]"); if(b)b.disabled=false; }); };
}
/* Connexion côté serveur (cookie de session). {local:true} = serveur indisponible → repli hors ligne. */
let _logoutP=null;
async function serverLogin(login,pass){
  try{ if(_logoutP) await _logoutP; }catch(e){}
  try{
    const r=await fetch("/api/auth/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({login,password:pass})});
    let j=null; try{ j=await r.json(); }catch(e){}
    if(r.ok&&j&&j.ok) return {ok:true,user:j.user};
    if(r.status===429) return {ok:false,locked:true,wait:(j&&j.retryAfter)||60};
    if(r.status===401||r.status===400) return {ok:false};
    return {local:true};
  }catch(e){ return {local:true}; }
}
async function verifyCurrent(u,password){
  try{
    const r=await fetch("/api/auth/verify",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password})});
    if(r.ok) return true;
    if(r.status===401||r.status===429) return false;
  }catch(e){}
  return verifyPw(u,password);
}
async function doLogin(login,pass){
  const err=(m)=>{ const e=el("lerr"); if(e)e.textContent=m; };
  const sl=await serverLogin(login,pass);
  if(sl.locked){ err("Trop d'échecs — réessayez dans "+Math.max(1,Math.ceil(sl.wait/60))+" min."); return; }
  if(sl.ok===false){ err(t("bad_login")); return; }
  if(sl.ok){
    try{ await pullCentral(false); }catch(e){}
    const su=DB.users.find(x=>x.id===sl.user.id);
    if(!su){ err("Compte introuvable sur le serveur."); return; }
    if(su.actif===false){ err(t("bad_login")); return; }
    if((su.role==="HOTEL"||su.role==="RECEPTION")){ const h=hotelOf(su.hotelId); if(!h||!h.actif){ err(t("susp")); return; } }
    su.secFails=0; su.lockUntil=null; su.lastLogin=now(); persist();
    if(su.mustChange||sl.user.mustChange){ su.mustChange=true; forceChangeModal(su); return; }
    startSession(su); return;
  }
  const u=DB.users.find(x=>x.login===login || (x.login||"").toLowerCase()===String(login||"").toLowerCase());
  // Bases v4 : pas de champ actif → considéré actif. Seul actif===false bloque.
  if(!u || u.actif===false){ logAudit("SECURITE","Échec de connexion (identifiant inconnu ou inactif) : "+login); err(t("bad_login")); return; }
  if(u.lockUntil && u.lockUntil>Date.now()){ err("Compte verrouillé — réessayez dans "+Math.ceil((u.lockUntil-Date.now())/60000)+" min."); return; }
  const ok=await verifyPw(u,pass);
  if(!ok){ u.secFails=(u.secFails||0)+1;
    if(u.secFails>=MAX_FAILS){ u.lockUntil=Date.now()+LOCK_MIN*60000; u.secFails=0; logAudit("SECURITE","Verrouillage ("+LOCK_MIN+" min) après "+MAX_FAILS+" échecs : "+login); persist(); err("Trop d'échecs — compte verrouillé "+LOCK_MIN+" min."); return; }
    logAudit("SECURITE","Échec de connexion : "+login); persist();
    const left=MAX_FAILS-u.secFails; err(t("bad_login")+(left<=3?" — "+left+" essai(s) restant(s).":"")); return; }
  if((u.role==="HOTEL"||u.role==="RECEPTION")){ const h=hotelOf(u.hotelId); if(!h||!h.actif){ err(t("susp")); return; } }
  u.secFails=0; u.lockUntil=null;
  // migration transparente : mot de passe en clair → haché dès la 1re connexion réussie
  if(!u.pw && u.pass!=null && CRYPTO_OK){ try{ await setPw(u,pass); }catch(e){} }
  u.lastLogin=now(); persist();
  if(u.mustChange){ forceChangeModal(u); return; }
  startSession(u);
}
function startSession(u){
  SESS={id:u.id,login:u.login,role:u.role,nom:u.nom,hotelId:u.hotelId,dept:u.dept||null}; save(SESS_KEY,SESS);
  logAudit("SESSION","Connexion : "+u.nom+" ("+ROLE_LABEL[u.role]+")");
  CURRENT=can("dash")?"dash":(NAV.flatMap(g=>g.items).find(i=>i.roles.includes(u.role))||{id:"settings"}).id;
  renderApp(); startIdle(); startAutoSync();
}
function logout(){ if(SESS) logAudit("SESSION","Déconnexion : "+SESS.nom); try{ _logoutP=Promise.resolve().then(()=>pushCentral(false)).catch(()=>{}).then(()=>fetch("/api/auth/logout",{method:"POST",keepalive:true})).catch(()=>{}); }catch(e){} SESS=null; localStorage.removeItem(SESS_KEY); stopScanner(); stopIdle(); stopAutoSync(); renderLogin(); }
/* Changement de mot de passe (forcé à la 1re connexion ou volontaire) */
function forceChangeModal(u){
  el("app").classList.add("hidden"); el("login").classList.remove("hidden"); el("login").innerHTML="";
  pwChangeModal(u,true);
}
function pwChangeModal(u,forced){
  const needCurrent=!forced;
  modal((forced?"Définir un mot de passe fort":"Changer le mot de passe"),
    `${forced?`<div class="alertbar" style="background:var(--warnL);border-color:var(--warn);color:var(--warn);margin-bottom:12px"><span class="big">🔐</span><div>Première connexion de <b>${esc(u.login)}</b> — remplacez le mot de passe provisoire par un mot de passe fort.</div></div>`:""}
    <form class="form c1" id="pcf" autocomplete="off">
      ${needCurrent?`<div class="f"><label>Mot de passe actuel</label><input type="password" id="pc_old" autocomplete="current-password"></div>`:""}
      <div class="f"><label>Nouveau mot de passe</label><input type="password" id="pc_new" autocomplete="new-password"><div id="pc_meter"></div><div class="hint" style="margin-top:4px">${PW_RULE}</div></div>
      <div class="f"><label>Confirmer</label><input type="password" id="pc_cnf" autocomplete="new-password"></div>
      <div class="err" id="pc_err"></div>
    </form>`,
    `${forced?"":`<button class="btn sec" data-mclose="1">${t("cancel")}</button>`}<button class="btn" id="pc_save">${t("save")}</button>`);
  if(forced){ el("modalBack").onclick=null; const x=$("#mx"); if(x)x.style.display="none"; }
  const ne=$("#pc_new"); ne.oninput=()=>{ $("#pc_meter").innerHTML=pwMeter(ne.value); };
  $("#pc_save").onclick=async()=>{
    const er=(m)=>{ $("#pc_err").textContent=m; };
    if(needCurrent && !(await verifyCurrent(u,$("#pc_old").value))){ er("Mot de passe actuel incorrect."); return; }
    const np=$("#pc_new").value;
    if(!pwValid(np,u.login)){ er("Mot de passe trop faible. "+PW_RULE); return; }
    if(np!==$("#pc_cnf").value){ er("La confirmation ne correspond pas."); return; }
    await setPw(u,np); u.mustChange=false; u.secFails=0; u.lockUntil=null; persist();
    logAudit("SECURITE","Mot de passe modifié : "+u.login);
    closeModal(); const x=$("#mx"); if(x)x.style.display="";
    if(forced){ toast("Mot de passe enregistré","ok"); startSession(u); }
    else toast("Mot de passe modifié","ok");
  };
}

function renderApp(){
  el("login").classList.add("hidden"); el("app").classList.remove("hidden");
  renderSide(); renderTop(); renderView();
}
function renderSide(){
  const h=SESS.hotelId?hotelOf(SESS.hotelId):null;
  let html=`<div class="sbrand"><div class="r">${t("republic")}</div><div class="d">Unité · Dignité · Travail</div>
    <img src="${EMBLEM}" alt=""><div class="m">${t("ministry")}</div><div class="s">SIGCH</div></div><div class="nav">`;
  NAV.forEach(grp=>{
    const items=grp.items.filter(i=>i.roles.includes(SESS.role));
    if(!items.length) return;
    html+=`<div class="grp">${t(grp.g)}</div>`;
    items.forEach(i=>{
      const b=i.badge?i.badge():0;
      html+=`<a data-m="${i.id}" class="${CURRENT===i.id?"on":""}"><span class="ic">${i.ic}</span><span>${t(i.label)}</span>${b?`<span class="bdg ${i.red?"red":""}">${b}</span>`:""}</a>`;
    });
  });
  html+=`</div><div class="sfoot">${h?esc(h.nom):"Portée nationale"}<br>v2.0 · mémoire locale</div>`;
  el("side").innerHTML=html;
  $$("#side .nav a").forEach(a=>a.onclick=()=>{ CURRENT=a.dataset.m; el("side").classList.remove("open"); el("sideBack").classList.remove("on"); renderSide(); renderTop(); renderView(); });
  el("sideBack").onclick=()=>{ el("side").classList.remove("open"); el("sideBack").classList.remove("on"); };
}
function renderTop(){
  const item=NAV.flatMap(g=>g.items).find(i=>i.id===CURRENT);
  const h=SESS.hotelId?hotelOf(SESS.hotelId):null;
  el("top").innerHTML=`<button class="burger" id="burger">☰</button>
    <h1>${item?t(item.label):""}</h1><div class="sp"></div>
    <span class="pill noprint" id="netPill" title="État de la connexion"><span class="dot" id="netDot"></span><span id="netTxt">${t("memloc")}</span></span>
    <div class="who"><b>${esc(SESS.nom)}</b><br>${ROLE_LABEL[SESS.role]}${h?" · "+esc(h.nom):""}</div>
    <span class="seg sm noprint" id="topLang">${["fr","en","ru"].map(l=>`<button type="button" data-l="${l}" class="${CFG.lang===l?"on":""}">${l.toUpperCase()}</button>`).join("")}</span>
    <button class="btn sec sm noprint" id="btnTheme" title="Thème clair / sombre" aria-label="Changer de thème" style="padding:7px 11px">${CFG.theme==="dark"?"☀️":"🌙"}</button>
    <button class="btn sec sm" id="btnOut" aria-label="${t("signout")}" title="${t("signout")}">${t("signout")}</button>`;
  el("burger").onclick=()=>{ el("side").classList.toggle("open"); el("sideBack").classList.toggle("on"); };
  $$("#topLang button").forEach(b=>b.onclick=()=>{ CFG.lang=b.dataset.l; saveCfg(); renderSide(); renderTop(); renderView(); });
  el("btnTheme").onclick=()=>{ CFG.theme=CFG.theme==="dark"?"light":"dark"; saveCfg(); renderTop(); };
  el("btnOut").onclick=logout;
  updateNet();
}
function updateNet(){ const on=navigator.onLine; const d=$("#netDot"),tx=$("#netTxt"),pill=$("#netPill");
  if(d) d.style.background=on?"#2cbe6a":"var(--bad)";
  if(tx) tx.textContent=on?t("memloc"):"Hors ligne";
  if(pill){ pill.style.color=on?"":"var(--bad)"; pill.title=on?"Connecté · données locales":"Hors ligne · l'application reste utilisable, données locales"; }
}
function renderView(){
  const map={dash:viewDash,checkin:viewCheckin,present:viewPresent,departures:viewDepartures,reservations:viewResa,
    ranking:viewRanking,prefmap:viewPrefMap,registry:viewRegistry,watchlist:viewWatch,alerts:viewAlerts,hotels:viewHotels,rooms:viewRooms,connectors:viewConnectors,fiscal:viewFiscal,
    users:viewUsers,journal:viewJournal,sync:viewSync,settings:viewSettings,help:viewHelp};
  const fn=map[CURRENT]||viewDash;
  if(!can(CURRENT)){ el("view").innerHTML=`<div class="empty"><span class="big">🔒</span>Accès non autorisé pour ce profil.</div>`; return; }
  el("view").scrollTop=0; fn();
}
/* modale & utilitaires UI */
function modal(title,bodyHtml,footHtml,wide){
  el("modal").className="modal"+(wide?" wide":"");
  el("modal").innerHTML=`<div class="mhead"><h3>${title}</h3><button class="x" id="mx">✕</button></div>
    <div class="mbody">${bodyHtml}</div>${footHtml?`<div class="mfoot">${footHtml}</div>`:""}`;
  el("modalBack").classList.add("on");
  el("mx").onclick=closeModal;
  el("modalBack").onclick=(e)=>{ if(e.target===el("modalBack")) closeModal(); };
}
function closeModal(){ el("modalBack").classList.remove("on"); el("modal").innerHTML=""; }
function opt(list,sel,valFn,labFn){ return list.map(x=>{const v=valFn?valFn(x):x[0],l=labFn?labFn(x):x[1]; return `<option value="${esc(v)}"${norm(v)===norm(sel)?" selected":""}>${esc(l)}</option>`;}).join(""); }
function csvExport(rows,head,name){
  const esc2=(v)=>'"'+String(v==null?"":v).replace(/"/g,'""')+'"';
  const data="﻿"+head.map(esc2).join(";")+"\n"+rows.map(r=>r.map(esc2).join(";")).join("\n");
  dlBlob(new Blob([data],{type:"text/csv;charset=utf-8"}),name.endsWith(".csv")?name:name+".csv");
}
function dlAnchor(blob,name){ const url=URL.createObjectURL(blob); const a=document.createElement("a"); a.href=url; a.download=name; document.body.appendChild(a); a.click(); setTimeout(()=>{a.remove();URL.revokeObjectURL(url);},300); }
async function dlBlob(blob,name){
  // Aperçu claude.ai : via la capacité « downloads » si disponible ; déploiement local : lien de téléchargement classique.
  try{ if(window.claude&&typeof claude.use==="function"){ const dl=await claude.use("downloads"); if(dl&&dl.save){ await dl.save({filename:name,data:blob}); return; } } }catch(e){}
  dlAnchor(blob,name);
}
/* Export Excel (classeur SpreadsheetML ouvrable par Excel/LibreOffice, sans dépendance) */
function xlsExport(rows,head,name,title){
  const ex=(v)=>String(v==null?"":v).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
  const th=head.map(h=>`<th style="background:#15639c;color:#fff;border:1px solid #9aa;padding:4px 7px;text-align:left">${ex(h)}</th>`).join("");
  const tr=rows.map(r=>`<tr>${r.map(c=>`<td style="border:1px solid #c7ced6;padding:3px 6px;mso-number-format:'\\@'">${ex(c)}</td>`).join("")}</tr>`).join("");
  const html=`<html xmlns:x="urn:schemas-microsoft-com:office:excel"><head><meta charset="utf-8"><!--[if gte mso 9]><xml><x:ExcelWorkbook><x:ExcelWorksheets><x:ExcelWorksheet><x:Name>${ex((title||"Export").slice(0,28))}</x:Name><x:WorksheetOptions><x:DisplayGridlines/></x:WorksheetOptions></x:ExcelWorksheet></x:ExcelWorksheets></x:ExcelWorkbook></xml><![endif]--></head><body>${title?`<h3>${ex(title)}</h3>`:""}<table border="1">${`<thead><tr>${th}</tr></thead><tbody>${tr}</tbody>`}</table></body></html>`;
  dlBlob(new Blob(["\ufeff"+html],{type:"application/vnd.ms-excel;charset=utf-8"}),(name.replace(/\.(csv|xlsx?)$/,""))+".xls");
}
/* Export PDF tabulaire officiel (via impression → « Enregistrer au format PDF ») */
function tablePDF(title,head,rows,name,sub){
  const ex=(v)=>esc(v); const n=head.length;
  $("#printArea").innerHTML=`<div class="pfiche" style="font-family:Arial,sans-serif;color:#15202e">
    <div class="phead" style="display:flex;align-items:center;gap:12px;border-bottom:2px solid #15639c;padding-bottom:8px">
      <img src="${EMBLEM}" style="width:52px;height:52px"><div><div style="font-weight:800;letter-spacing:1px">RÉPUBLIQUE CENTRAFRICAINE</div><div style="font-size:11px;color:#6b5a10;font-weight:700;text-transform:uppercase">Ministère de la Sécurité Publique — Contrôle National Hôtelier</div></div>
      <div style="margin-left:auto;text-align:right;font-size:11px">SIGCH<br><b>${rows.length} enregistrement(s)</b></div></div>
    <h2 style="font-size:15px;text-transform:uppercase;letter-spacing:.5px;text-align:center;border-bottom:1px solid #15639c;padding-bottom:6px;margin:12px 0 6px">${ex(title)}</h2>
    ${sub?`<div style="font-size:11.5px;margin-bottom:8px">${ex(sub)}</div>`:""}
    <table style="width:100%;border-collapse:collapse;font-size:9.5px">
      <thead><tr>${head.map((h,i)=>`<th style="border:1px solid #9aa;padding:4px 5px;background:#eef2f7;text-align:${i?"right":"left"};text-transform:uppercase;font-size:8.5px">${ex(h)}</th>`).join("")}</tr></thead>
      <tbody>${rows.map(r=>`<tr>${r.map((c,i)=>`<td style="border:1px solid #c0c6cf;padding:3px 5px;${i?"text-align:right;white-space:nowrap":""}">${ex(c)}</td>`).join("")}</tr>`).join("")}</tbody>
    </table>
    <div class="pfoot" style="display:flex;justify-content:space-between;font-size:9.5px;color:#6b7686;margin-top:14px"><span>Généré le ${fmtDT(now())} par ${esc(SESS.nom)}</span><span>SIGCH — Contrôle National Hôtelier</span></div>
  </div>`;
  logAudit("EXPORT","Export PDF : "+title+" ("+rows.length+" lignes)"); window.print();
}
/* Barre d'export réutilisable (CSV · Excel · PDF) */
function exportBar(id){ return `<span id="${id}" style="display:inline-flex;gap:6px;flex-wrap:wrap"><button class="btn sec sm" data-x="csv">⬇ CSV</button><button class="btn sec sm" data-x="xls">⬇ Excel</button><button class="btn sec sm" data-x="pdf">🖨️ PDF</button></span>`; }
function bindExport(id,getData,name,title,sub){ $$("#"+id+" [data-x]").forEach(b=>b.onclick=()=>{ const d=getData(); if(!d.rows.length){toast("Aucune donnée à exporter","warn");return;} const fn=name+"_"+todayISO();
  if(b.dataset.x==="csv") csvExport(d.rows,d.head,fn+".csv");
  else if(b.dataset.x==="xls") xlsExport(d.rows,d.head,fn,title);
  else tablePDF(title,d.head,d.rows,fn,typeof sub==="function"?sub():sub);
  if(b.dataset.x!=="pdf") logAudit("EXPORT",title+" ("+b.dataset.x.toUpperCase()+", "+d.rows.length+" lignes)"); }); }
/* ============ Logique métier partagée ============ */
function watchMatch(g){
  // Concordance fiable par n° de document ; sinon nom + prénom + date de naissance (évite les faux positifs sur patronymes courants).
  return DB.watchlist.find(w=>
    (w.numDoc && norm(w.numDoc)===norm(g.numDoc)) ||
    (norm(w.nom)===norm(g.nom) && norm(w.prenom)===norm(g.prenom) && norm(g.nom)
      && w.dateNaissance && g.dateNaissance && w.dateNaissance===g.dateNaissance) );
}
function presentDuplicates(g){ // même document déjà présent ailleurs (sans sortie)
  return DB.stays.filter(s=>!s.sortie && s.id!==g.id && norm(s.numDoc)===norm(g.numDoc) && norm(g.numDoc));
}
function statusTags(s){
  let h="";
  if(s.signale) h+=`<span class="tag bad">${t("st_flag")}</span> `;
  if(!s.sortie) h+=`<span class="tag ok">${t("st_present")}</span> `; else h+=`<span class="tag">${t("st_out")}</span> `;
  if(s.dateExp && s.dateExp<todayISO()) h+=`<span class="tag warn">${t("st_expired")}</span> `;
  if(!s.sortie && s.departPrevu && s.departPrevu<todayISO()) h+=`<span class="tag warn">${t("st_overrun")}</span> `;
  return h;
}
function raiseAlert(stay,w){
  const a={id:uid("A"),stayId:stay.id,hotelId:stay.hotelId,personne:stay.nom+" "+stay.prenom,numDoc:stay.numDoc,niveau:w.niveau,motif:w.motif,date:now(),traitee:false};
  DB.alerts.unshift(a); persist(); beep();
  logAudit("ALERTE","Correspondance fichier des signalés — "+a.personne+" ("+a.numDoc+") à "+(hotelOf(stay.hotelId)||{}).nom);
  toast(stay.nom+" "+stay.prenom+" — niveau "+w.niveau+". La police est notifiée.","bad","⚠ Personne signalée détectée");
}
/* ============ Vue : Tableau de bord ============ */
function viewDash(){
  const stays=scopeStays();
  const present=stays.filter(s=>!s.sortie);
  const in24=stays.filter(s=>s.entree && Date.now()-new Date(s.entree)<864e5).length;
  const out24=stays.filter(s=>s.sortie && Date.now()-new Date(s.sortie)<864e5).length;
  const active=DB.alerts.filter(a=>!a.traitee);
  const national=SESS.role==="ADMIN"||SESS.role==="POLICE";
  // série 14 jours (entrées)
  const days=[]; for(let i=13;i>=0;i--){ const d=new Date(); d.setDate(d.getDate()-i); days.push(d); }
  const serie=days.map(d=>{ const k=d.toISOString().slice(0,10); return stays.filter(s=>s.entree&&s.entree.slice(0,10)===k).length; });
  const maxS=Math.max(1,...serie);
  // nationalités présentes
  const nat={}; present.forEach(s=>{ const k=s.nationalite||"??"; nat[k]=(nat[k]||0)+1; });
  const natTop=Object.entries(nat).sort((a,b)=>b[1]-a[1]).slice(0,8); const maxN=Math.max(1,...natTop.map(x=>x[1]));
  // étrangers à séjours multiples
  const freq={}; stays.forEach(s=>{ const n=(s.nationalite||"").toUpperCase(); if(!n||n==="CAF")return; const k=norm(s.numDoc)||norm(s.nom+s.prenom); if(!freq[k])freq[k]={nom:s.nom,prenom:s.prenom,nat:n,doc:s.numDoc,n:0}; freq[k].n++; });
  const topFreq=Object.values(freq).filter(g=>g.n>=2).sort((a,b)=>b.n-a.n).slice(0,6);

  // capacité, occupation et répartition
  const actifs=DB.hotels.filter(h=>h.actif);
  const capTotal = national ? actifs.reduce((a,h)=>a+(h.chambres||0),0) : ((hotelOf(SESS.hotelId)||{}).chambres||0);
  const occ = capTotal ? Math.min(100,Math.round(present.length/capTotal*100)) : null;
  const byH={}; present.forEach(s=>{ byH[s.hotelId]=(byH[s.hotelId]||0)+1; });
  const topH=Object.entries(byH).map(([id,n])=>({h:hotelOf(id),n})).filter(x=>x.h).sort((a,b)=>b.n-a.n).slice(0,6);
  const maxH=Math.max(1,...topH.map(x=>x.n));
  const serieOut=days.map(d=>{ const k=d.toISOString().slice(0,10); return stays.filter(s=>s.sortie&&s.sortie.slice(0,10)===k).length; });
  const maxF=Math.max(1,...serie,...serieOut);
  const distroNat = natTop.length?`<div class="distro">${natTop.map(([k,v])=>`<div class="row"><b>${esc(natName(k))}</b><div class="bar"><i style="width:${Math.round(v/maxN*100)}%"></i></div><span style="text-align:right">${v}</span></div>`).join("")}</div>`:`<div class="empty"><span class="big">🌍</span>${t("d_nopresent")}</div>`;

  const libres = capTotal ? Math.max(0,capTotal-present.length) : null;
  let html="";
  if(national && active.length) html+=`<div class="alertbar noprint"><span class="big">⚠</span><div style="flex:1">${active.length} alerte(s) active(s) — personnes signalées détectées à l'enregistrement.</div><button class="btn red sm" id="goA">Voir les alertes</button></div>`;
  // 1) Rangée d'indicateurs
  html+=`<div class="${national?"g6":"g5"}">
    ${kpi(t("d_present"),present.length,t("d_now"),"green","present")}
    ${kpi(t("d_in24"),in24,t("d_rec"),"blue","checkin")}
    ${kpi(t("d_out24"),out24,t("d_dep"),"gold","departures")}
    ${occ!=null?kpi(t("d_occ"),occ+" %",present.length+" / "+capTotal+" ch.","blue","present"):kpi(t("d_rooms"),"—",t("d_cap"),"blue","rooms")}
    ${national?kpi(t("d_hotels"),DB.hotels.length,actifs.length+" "+t("d_hact"),"blue",SESS.role==="ADMIN"?"hotels":""):""}
    ${national?kpi(t("d_alerts"),active.length,active.length?t("d_totreat"):t("d_sain"),active.length?"red":"green","alerts"):kpi(t("d_etab"),(hotelOf(SESS.hotelId)||{}).etoiles?("★".repeat((hotelOf(SESS.hotelId)||{}).etoiles)):"—",(hotelOf(SESS.hotelId)||{}).quartier||"","gold")}
  </div>`;
  // 2) Flux (large) + jauge d'occupation
  const occPct=occ||0; const R=70, Cc=2*Math.PI*R, dash=Cc, off=Cc*(1-Math.min(100,occPct)/100);
  html+=`<div class="g2w">
    <div class="card"><h3><span class="ic">📈</span>${t("d_flux")}<span class="hint" style="margin-left:auto;font-weight:700;display:inline-flex;gap:11px"><span style="color:var(--acc)">■ ${t("d_entrees")}</span><span style="color:var(--gold)">■ ${t("d_sorties")}</span></span></h3>
      <div class="flux">${serie.map((v,i)=>`<div class="d" title="${days[i].toLocaleDateString('fr-FR')} — entrées ${v} · sorties ${serieOut[i]}"><div class="pair"><i style="height:${Math.round(v/maxF*120)}px"></i><u style="height:${Math.round(serieOut[i]/maxF*120)}px"></u></div><em>${days[i].getDate()}/${days[i].getMonth()+1}</em></div>`).join("")}</div></div>
    <div class="card"><h3><span class="ic">◴</span>${national?t("d_occ_res"):t("d_occ_etab")}</h3>
      ${occ!=null?`<div class="gauge"><svg viewBox="0 0 168 168" width="168" height="168"><circle class="ring" cx="84" cy="84" r="${R}"/><circle class="val" cx="84" cy="84" r="${R}" stroke-dasharray="${dash}" stroke-dashoffset="${off}"/></svg><div class="ctr"><div class="pc">${occPct} %</div><div class="cap">${present.length} / ${capTotal} ${t("d_chambres")}</div></div></div>
      <div class="distro" style="margin-top:6px"><div class="row" style="grid-template-columns:1fr 2fr 42px"><b>${t("d_occupees")}</b><div class="bar"><i style="width:${occPct}%"></i></div><span style="text-align:right">${present.length}</span></div>
        <div class="row" style="grid-template-columns:1fr 2fr 42px"><b>${t("d_libres")}</b><div class="bar"><i style="width:${libres!=null&&capTotal?Math.round(libres/capTotal*100):0}%;background:var(--ok)"></i></div><span style="text-align:right">${libres!=null?libres:"—"}</span></div></div>`
      :`<div class="empty"><span class="big">◴</span>${t("d_capnone")}<div class="hint" style="margin-top:4px">Saisissez le nombre de chambres des établissements.</div></div>`}</div>
  </div>`;
  // 3) Présents par établissement + Nationalités
  html+=`<div class="grid g2">
    ${national
      ? `<div class="card"><h3><span class="ic">🏨</span>${t("d_byhotel")}</h3>${topH.length?`<div class="distro">${topH.map(x=>`<div class="row" style="grid-template-columns:minmax(0,1.3fr) 2fr 34px"><b style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(x.h.nom)}</b><div class="bar"><i style="width:${Math.round(x.n/maxH*100)}%"></i></div><span style="text-align:right">${x.n}</span></div>`).join("")}</div>`:`<div class="empty"><span class="big">🏨</span>${t("d_nopresent")}</div>`}</div>`
      : `<div class="card"><h3><span class="ic">🚪</span>${t("d_follow")}</h3><div class="distro"><div class="row" style="grid-template-columns:1fr 2fr 42px"><b>${t("d_depprev")}</b><div class="bar"><i style="width:60%"></i></div><span style="text-align:right">${scopeStays().filter(s=>!s.sortie&&s.departPrevu===todayISO()).length}</span></div><div class="row" style="grid-template-columns:1fr 2fr 42px"><b>${t("d_overrun")}</b><div class="bar"><i style="width:40%;background:var(--bad)"></i></div><span style="text-align:right">${scopeStays().filter(s=>!s.sortie&&s.departPrevu&&s.departPrevu<todayISO()).length}</span></div></div></div>`}
    <div class="card"><h3><span class="ic">🌍</span>${t("d_nat")}</h3>${distroNat}</div>
  </div>`;
  // 4) Séjours multiples (police)
  if(national) html+=`<div class="card"><h3><span class="ic">🧭</span>${t("d_multi")}</h3>
    ${topFreq.length?`<div class="tw"><table class="t"><thead><tr><th>${t("col_id")}</th><th>${t("col_natfull")}</th><th>${t("col_doc")}</th><th class="n">${t("col_sej")}</th></tr></thead><tbody>
      ${topFreq.map(g=>`<tr class="rowclick" data-doc="${esc(g.doc)}"><td><b>${esc(g.nom)}</b> ${esc(g.prenom)}</td><td>${esc(natName(g.nat))}</td><td style="font-family:monospace">${esc(g.doc)}</td><td class="n"><b>${g.n}</b></td></tr>`).join("")}
    </tbody></table></div>`:`<div class="empty"><span class="big">🧭</span>${t("d_nomulti")}</div>`}</div>`;
  // 5) Dernières entrées
  html+=`<div class="card"><h3><span class="ic">🕑</span>${t("d_last")}</h3>${guestTable([...stays].sort((a,b)=>(b.entree||"").localeCompare(a.entree||"")).slice(0,8),{hotel:national})}</div>`;
  el("view").innerHTML=html;
  if(el("goA")) el("goA").onclick=()=>go("alerts");
  bindKpis(); bindGuestRows();
  $$("#view [data-doc]").forEach(r=>r.onclick=()=>{ const s=DB.stays.find(x=>norm(x.numDoc)===norm(r.dataset.doc)); if(s) openFiche(s); });
}
function kpi(l,v,s,cls,go2){ return `<div class="kpi ${cls||""}" data-go="${go2||""}"><div class="l">${esc(l)}</div><div class="v">${v}</div><div class="s">${esc(s)}</div></div>`; }
function bindKpis(){ $$("#view .kpi[data-go], #view .statchip[data-go]").forEach(k=>{ const g=k.dataset.go; if(g&&can(g)) k.onclick=()=>go(g); else k.style.cursor="default"; }); }
function go(m){ CURRENT=m; renderSide(); renderTop(); renderView(); }

/* ============ Tableau générique des séjours ============ */
function guestTable(rows,opts){
  opts=opts||{};
  if(!rows.length) return `<div class="empty"><span class="big">🗂️</span>${t("none")}</div>`;
  const national=opts.hotel;
  let h=`<div class="tw"><table class="t"><thead><tr><th>${t("col_id")}</th><th>${t("col_doc")}</th><th>${t("col_nat")}</th>${national?"<th>"+t("col_etab")+"</th>":""}<th>${t("col_ch")}</th><th>${t("col_in")}</th>${opts.exit?"<th>"+t("col_out")+"</th>":""}<th>${t("col_status")}</th><th></th>${opts.action?"<th></th>":""}</tr></thead><tbody>`;
  rows.forEach(s=>{ const ht=hotelOf(s.hotelId);
    h+=`<tr class="rowclick" data-fiche="${s.id}" style="${s.signale?"background:var(--badL)":""}">
      <td><b>${esc(s.nom)}</b> ${esc(s.prenom)}<div class="hint">${s.sexe||"—"} · ${fmtD(s.dateNaissance)}${ageFrom(s.dateNaissance)?" ("+ageFrom(s.dateNaissance)+" ans)":""}</div></td>
      <td style="font-family:monospace;font-size:12px">${esc(docName(s.typeDoc).split(" ")[0])}<br>${esc(s.numDoc)}</td>
      <td>${esc(s.nationalite||"—")}</td>
      ${national?`<td>${ht?esc(ht.nom):"—"}<div class="hint">${ht?esc(ht.ville):""}</div></td>`:""}
      <td>${esc(s.chambre)}</td><td>${fmtDT(s.entree)}</td>${opts.exit?`<td>${fmtDT(s.sortie)}</td>`:""}
      <td>${statusTags(s)}</td>
      <td><button class="btn ghost sm" data-fiche2="${s.id}">${t("details")}</button></td>
      ${opts.action?`<td>${!s.sortie?`<button class="btn ok sm" data-out="${s.id}">Sortie ↦</button>`:""}</td>`:""}
    </tr>`;
  });
  return h+"</tbody></table></div>";
}
function bindGuestRows(){
  $$("#view [data-fiche]").forEach(r=>r.onclick=(e)=>{ if(e.target.dataset.out) return; const s=DB.stays.find(x=>x.id===r.dataset.fiche); if(s) openFiche(s); });
  $$("#view [data-fiche2]").forEach(b=>b.onclick=(e)=>{ e.stopPropagation(); const s=DB.stays.find(x=>x.id===b.dataset.fiche2); if(s) openFiche(s); });
  $$("#view [data-out]").forEach(b=>b.onclick=(e)=>{ e.stopPropagation(); doCheckout(b.dataset.out); });
}
function doCheckout(id){
  const s=DB.stays.find(x=>x.id===id); if(!s||s.sortie) return;
  s.sortie=now(); persist(); logAudit("SORTIE","Sortie : "+s.nom+" "+s.prenom+" — "+(hotelOf(s.hotelId)||{}).nom+", ch. "+s.chambre);
  toast("Sortie enregistrée — "+s.nom+" "+s.prenom,"ok"); renderSide(); renderView();
}
/* ============ Vue : Enregistrement (check-in) ============ */
const EMPTY={nom:"",prenom:"",sexe:"",dateNaissance:"",nationalite:"CAF",typeDoc:"CNI",numDoc:"",dateExp:"",telPrefix:"+236",telephone:"",email:"",chambre:"",motif:"",provenance:"",destination:"Bangui",departPrevu:""};
let FORM=Object.assign({},EMPTY), PORTRAIT=null, PHOTODOC=null;
function viewCheckin(){
  FORM=Object.assign({},EMPTY); PORTRAIT=null; PHOTODOC=null;
  const admin=SESS.role==="ADMIN";
  const hid= admin ? (FORM.hotelId||DB.hotels[0].id) : SESS.hotelId;
  const rooms=DB.rooms.filter(r=>r.hotelId===hid && r.actif);
  el("view").innerHTML=`
  <div class="grid g2" style="align-items:start">
    <div class="card"><h3><span class="ic">🪪</span>Fiche individuelle de police</h3>
      <form id="cform" class="form">
        ${admin?`<div class="f full"><label>Établissement</label><select id="f_hotel">${opt(DB.hotels.filter(h=>h.actif),hid,h=>h.id,h=>h.nom)}</select></div>`:""}
        <div class="f req"><label>Nom</label><input id="f_nom"></div>
        <div class="f req"><label>Prénom(s)</label><input id="f_prenom"></div>
        <div class="f"><label>Sexe</label><select id="f_sexe"><option value="">—</option><option value="M">Masculin</option><option value="F">Féminin</option></select></div>
        <div class="f"><label>Date de naissance</label><input id="f_dateNaissance" type="date"></div>
        <div class="f"><label>Nationalité</label><select id="f_nationalite">${opt(NATIONALITES,"CAF")}</select></div>
        <div class="f"><label>Type de pièce</label><select id="f_typeDoc">${opt(DOC_TYPES,"CNI")}</select></div>
        <div class="f req"><label>N° du document</label><input id="f_numDoc" style="font-family:monospace"></div>
        <div class="f"><label>Expiration de la pièce</label><input id="f_dateExp" type="date"></div>
        <div class="f"><label>Téléphone</label><div style="display:flex;gap:6px"><select id="f_telPrefix" style="flex:0 0 120px">${opt(PREFIXES,"+236",p=>p[0],p=>p[0]+" "+p[1])}</select><input id="f_telephone" placeholder="72 00 00 00"></div></div>
        <div class="f"><label>Adresse e-mail</label><input id="f_email" type="email" placeholder="nom@exemple.com"></div>
        <div class="f req" id="fChambreWrap"><label>Chambre</label>${chambreControl(rooms,hotelOf(hid))}</div>
        <div class="f"><label>Motif du séjour</label><select id="f_motif"><option value="">—</option>${MOTIFS.map(m=>`<option>${m}</option>`).join("")}</select></div>
        <div class="f"><label>Provenance</label><input id="f_provenance" list="lieux"></div>
        <div class="f"><label>Destination</label><input id="f_destination" list="lieux" value="Bangui"></div>
        <div class="f"><label>Départ prévu</label><input id="f_departPrevu" type="date"></div>
        <datalist id="lieux">${Object.keys(PREFECTURES).filter(p=>p!=="Bangui").map(p=>p+" (préfecture)").concat(VILLES_RCA).concat(["Aéroport Bangui M'Poko","N'Djamena (Tchad)","Douala (Cameroun)","Kinshasa (RD Congo)","Paris (France)","Istanbul (Turquie)"]).map(v=>`<option value="${esc(v)}">`).join("")}</datalist>
        <div class="f full" style="display:flex;gap:10px;align-items:center;margin-top:4px">
          <button class="btn" type="submit">✓ ${t("save")}</button>
          <span class="hint">Ctrl + Entrée pour enregistrer</span>
        </div>
      </form>
    </div>
    <div style="display:flex;flex-direction:column;gap:14px">
      <div class="card" style="margin:0"><h3><span class="ic">🪪</span>Lecture automatique du document</h3>
        <div class="seg" id="capMode" style="width:100%;margin-bottom:12px">
          <button type="button" data-cap="ocr" class="on" style="flex:1">📷 OCR par photo</button>
          <button type="button" data-cap="scan" style="flex:1">🖨️ Scanner X50</button>
        </div>
        <div id="panOCR">${ocrInner()}</div>
        <div id="panScan" class="hidden">${scannerInner()}</div>
      </div>
      <div class="card"><h3><span class="ic">📷</span>Photo du client</h3>
        <div style="display:flex;gap:14px;align-items:flex-start;flex-wrap:wrap">
          <div style="text-align:center"><div id="pvPortrait" style="width:100px;height:124px;border:2px solid var(--acc);border-radius:10px;background:var(--head);display:flex;align-items:center;justify-content:center;overflow:hidden;color:var(--mut);font-size:11px;font-weight:700">PHOTO</div>
            <div style="display:flex;gap:5px;margin-top:6px"><button class="btn sec sm" id="capPortrait">📷 Caméra</button><button class="btn sec sm" id="impPortrait">Importer</button></div></div>
          <div class="hint" style="flex:1;min-width:150px;line-height:1.6">La <b>pièce scannée</b> est enregistrée automatiquement lors de la lecture du document ci-dessus. Ajoutez ici le <b>portrait</b> du client.<div id="pvDoc" class="hidden"></div></div>
        </div>
        <input type="file" id="fp" accept="image/*" class="hidden">
        <video id="cam" class="hidden" playsinline muted style="width:100%;border-radius:8px;margin-top:8px;max-height:220px;background:#000"></video>
        <div id="camctl" class="hidden" style="margin-top:6px"><button class="btn sm" id="camShot">Capturer</button> <button class="btn sec sm" id="camStop">Fermer</button></div>
      </div>
    </div>
  </div>`;
  bindCheckin(hid);
}
/* Numérotation par étage selon la capacité (quand aucune chambre n'est enregistrée) */
function genRooms(n){ n=Math.max(0,n|0); if(!n) return []; const per=n<=12?n:(n<=40?10:(n<=120?20:25)); const floors=Math.ceil(n/per); const out=[]; let c=0;
  for(let f=1;f<=floors&&c<n;f++){ for(let i=1;i<=per&&c<n;i++){ out.push((f*100+i).toString()); c++; } } return out; }
function chambreControl(rooms,hotel){
  if(rooms&&rooms.length){ const rs=rooms.slice().sort((a,b)=>a.numero.localeCompare(b.numero,undefined,{numeric:true}));
    return `<select id="f_chambre"><option value="">—</option>${rs.map(r=>`<option value="${esc(r.numero)}">Ch. ${esc(r.numero)}${r.type?" · "+esc(r.type):""}</option>`).join("")}<option value="__autre">Autre…</option></select>`; }
  const nums=hotel&&hotel.chambres>0?genRooms(hotel.chambres):[];
  if(nums.length) return `<select id="f_chambre"><option value="">—</option>${nums.map(nu=>`<option value="${nu}">Ch. ${nu}</option>`).join("")}<option value="__autre">Autre…</option></select>`;
  return `<input type="number" min="1" id="f_chambre" placeholder="N° de chambre">`;
}
/* (Re)construit et lie le champ Chambre pour un établissement donné */
function renderChambre(hid){
  const w=$("#fChambreWrap"); if(!w) return;
  const rs=DB.rooms.filter(r=>r.hotelId===hid&&r.actif);
  w.innerHTML=`<label>Chambre</label>${chambreControl(rs,hotelOf(hid))}`;
  const sel=$("#f_chambre");
  if(sel&&sel.tagName==="SELECT") sel.onchange=()=>{ if(sel.value==="__autre"){
    w.innerHTML=`<label>Chambre</label><div style="display:flex;gap:6px"><input type="number" min="1" id="f_chambre" placeholder="N° de chambre" style="flex:1"><button type="button" class="btn sec sm" id="chBack" title="Revenir à la liste">↩</button></div>`;
    const inp=$("#f_chambre"); if(inp)inp.focus(); const bk=$("#chBack"); if(bk)bk.onclick=()=>renderChambre(hid); } };
}
function bindCheckin(hid){
  bindScanner(); bindOCR();
  // basculement OCR photo / scanner matériel
  $$("#capMode button").forEach(b=>b.onclick=()=>{ const m=b.dataset.cap; $$("#capMode button").forEach(x=>x.classList.toggle("on",x===b));
    $("#panOCR").classList.toggle("hidden",m!=="ocr"); $("#panScan").classList.toggle("hidden",m!=="scan"); if(m!=="scan") stopScanner(); });
  const f=$("#cform");
  // Changer d'établissement ne réinitialise plus la fiche : on reconstruit seulement la liste des chambres.
  if($("#f_hotel")) $("#f_hotel").onchange=()=>renderChambre($("#f_hotel").value);
  renderChambre(hid); // génère la numérotation + lie l'option « Autre… »
  // Contrôle en direct : alerte dès la saisie si le document / l'identité figure au fichier des signalés ou est déjà présent ailleurs
  (function(){ const banner=document.createElement("div"); banner.id="wlLive";
    banner.style.cssText="display:none;grid-column:1/-1;margin:2px 0 6px;padding:10px 13px;border-radius:10px;font-weight:700;font-size:13px";
    f.insertBefore(banner,f.firstChild);
    const check=()=>{ const g=(id)=>{const e=$("#f_"+id);return e?e.value:"";};
      const probe={id:"_probe",numDoc:g("numDoc"),nom:g("nom"),prenom:g("prenom"),dateNaissance:g("dateNaissance")};
      const w=(probe.numDoc||(probe.nom&&probe.prenom&&probe.dateNaissance))?watchMatch(probe):null;
      const dups=probe.numDoc?presentDuplicates(probe):[];
      if(w){ banner.style.display="block"; banner.style.background="var(--badL)"; banner.style.color="var(--bad)"; banner.style.border="1px solid var(--bad)";
        banner.textContent="🚨 FICHIER DES SIGNALÉS ("+w.niveau+") — "+w.nom+" "+(w.prenom||"")+(w.motif?" · "+w.motif:""); }
      else if(dups.length){ banner.style.display="block"; banner.style.background="#fff6e5"; banner.style.color="#8a5a00"; banner.style.border="1px solid #e0a500";
        banner.textContent="⚠ Document déjà enregistré comme présent à "+(hotelOf(dups[0].hotelId)||{}).nom+"."; }
      else banner.style.display="none";
    };
    f.addEventListener("input",check);
  })();
  f.addEventListener("keydown",(e)=>{ if((e.ctrlKey||e.metaKey)&&e.key==="Enter"){ e.preventDefault(); submitCheckin(hid); } });
  f.onsubmit=(e)=>{ e.preventDefault(); submitCheckin(hid); };
  // photo
  let stream=null;
  const openCam=(target)=>{ navigator.mediaDevices.getUserMedia({video:{facingMode:"environment"}}).then(s=>{ stream=s; $("#cam").srcObject=s; $("#cam").play(); $("#cam").classList.remove("hidden"); $("#camctl").classList.remove("hidden"); $("#camShot").dataset.t=target; }).catch(()=>toast("Caméra indisponible — utilisez l'import.","warn")); };
  $("#capPortrait").onclick=()=>openCam("p");
  $("#camStop").onclick=()=>{ if(stream)stream.getTracks().forEach(t=>t.stop()); $("#cam").classList.add("hidden"); $("#camctl").classList.add("hidden"); };
  $("#camShot").onclick=()=>{ const v=$("#cam"),c=document.createElement("canvas"); c.width=v.videoWidth;c.height=v.videoHeight; c.getContext("2d").drawImage(v,0,0); const raw=c.toDataURL("image/jpeg",.85);
    if($("#camShot").dataset.t==="p"){ downscaleImg(raw,480,600,.82,(img)=>{PORTRAIT=img;const p=$("#pvPortrait");if(p)p.innerHTML=`<img src="${img}" style="width:100%;height:100%;object-fit:cover">`;}); }
    if(stream)stream.getTracks().forEach(t=>t.stop()); $("#cam").classList.add("hidden"); $("#camctl").classList.add("hidden"); };
  $("#impPortrait").onclick=()=>$("#fp").click();
  $("#fp").onchange=(e)=>{ const fl=e.target.files[0]; if(!fl)return; const r=new FileReader(); r.onload=()=>downscaleImg(r.result,480,600,.82,(img)=>{PORTRAIT=img;const p=$("#pvPortrait");if(p)p.innerHTML=`<img src="${img}" style="width:100%;height:100%;object-fit:cover">`;}); r.readAsDataURL(fl); };
}
function readForm(){ const g=(id)=>{const e=$("#f_"+id);return e?e.value:"";}; const o={}; Object.keys(EMPTY).forEach(k=>o[k]=g(k)); return o; }
function fillForm(d){ Object.keys(d).forEach(k=>{ const e=$("#f_"+k); if(e&&d[k]){ e.value=d[k]; } }); if(d.warn){} }
function submitCheckin(hid){
  const hotelId = $("#f_hotel")? $("#f_hotel").value : (SESS.hotelId||hid);
  const d=readForm();
  if(!d.nom||!d.prenom||!d.numDoc||!d.chambre){ toast(t("required"),"bad"); return; }
  if(d.departPrevu && d.departPrevu<todayISO()){ toast("La date de départ prévu ne peut pas être antérieure à aujourd'hui.","bad"); return; }
  if(d.dateNaissance && d.dateNaissance>todayISO()){ toast("La date de naissance ne peut pas être dans le futur.","bad"); return; }
  const s=Object.assign({id:uid("S"),fiche:"CNH-"+new Date().getFullYear()+"-"+Math.floor(100000+Math.random()*900000),hotelId,
    entree:now(),sortie:null,portrait:PORTRAIT,photoDoc:PHOTODOC,signale:false,reservationId:null},d);
  s.nom=s.nom.toUpperCase(); s.telephone=d.telephone?(d.telPrefix+" "+d.telephone):""; delete s.telPrefix;
  s.tarif=roomTarif(hotelId,d.chambre); // tarif/nuit capturé à l'enregistrement (comptabilité)
  const w=watchMatch(s);
  const dup=presentDuplicates(s);
  DB.stays.unshift(s);
  if(w){ s.signale=true; raiseAlert(s,w); }
  else { logAudit("ENTREE","Entrée : "+s.nom+" "+s.prenom+" ("+docName(s.typeDoc)+" "+s.numDoc+") — "+(hotelOf(hotelId)||{}).nom+", ch. "+s.chambre);
    toast("Entrée enregistrée — "+s.nom+" "+s.prenom+" · fiche "+s.fiche,"ok"); }
  if(dup.length){ toast("Ce document est déjà enregistré comme présent à "+(hotelOf(dup[0].hotelId)||{}).nom+". À vérifier.","warn","Double présence détectée"); logAudit("ALERTE","Double présence : "+s.numDoc+" présent à "+(hotelOf(dup[0].hotelId)||{}).nom+" et "+(hotelOf(hotelId)||{}).nom); }
  persist(); renderSide(); viewCheckin();
  if(w) setTimeout(()=>go("alerts"),400);
}
/* ============ Vue : Clients présents ============ */
function viewPresent(){
  const rows=scopeStays().filter(s=>!s.sortie).sort((a,b)=>(b.entree||"").localeCompare(a.entree||""));
  const national=SESS.role==="ADMIN"||SESS.role==="POLICE";
  el("view").innerHTML=`<div class="card"><h3><span class="ic">🛏️</span>Clients présents <span class="tag teal">${rows.length}</span><span class="sp"></span>
    ${(SESS.role==="HOTEL"||SESS.role==="RECEPTION")?`<button class="btn gold sm" id="rptHotel" style="margin-right:6px">🖨️ Rapport de l'établissement</button>`:`<button class="btn gold sm" id="rptDayP" style="margin-right:6px">🖨️ Rapport du jour</button>`}${exportBar("expP")}</h3>
    ${guestTable(rows,{hotel:national,action:(SESS.role!=="POLICE")})}</div>`;
  if($("#rptHotel")) $("#rptHotel").onclick=()=>reportHotel(SESS.hotelId);
  if($("#rptDayP")) $("#rptDayP").onclick=reportDuJour;
  bindGuestRows();
  bindExport("expP",()=>stayExportData(rows),"clients_presents","Clients présents");
}
/* ============ Vue : Départs du jour ============ */
function viewDepartures(){
  const stays=scopeStays();
  const today=todayISO();
  const due=stays.filter(s=>!s.sortie && s.departPrevu===today);
  const overdue=stays.filter(s=>!s.sortie && s.departPrevu && s.departPrevu<today);
  const doneToday=stays.filter(s=>s.sortie && s.sortie.slice(0,10)===today);
  const national=SESS.role==="ADMIN";
  el("view").innerHTML=`
  <div class="grid g3" style="margin-bottom:16px">
    ${kpi("Départs prévus aujourd'hui",due.length,"","blue")}
    ${kpi("Dépassements de séjour",overdue.length,"départ dépassé","red")}
    ${kpi("Sorties enregistrées (jour)",doneToday.length,"","green")}
  </div>
  ${overdue.length?`<div class="card"><h3><span class="ic">⏰</span>Dépassements — départ prévu dépassé</h3>${guestTable(overdue,{hotel:national,action:true})}</div>`:""}
  <div class="card"><h3><span class="ic">🚪</span>Départs prévus aujourd'hui</h3>${guestTable(due,{hotel:national,action:true})}</div>
  <div class="card"><h3><span class="ic">✅</span>Sorties déjà enregistrées aujourd'hui</h3>${guestTable(doneToday,{hotel:national,exit:true})}</div>`;
  bindGuestRows();
}
/* ============ Vue : Réservations ============ */
function viewResa(){
  const hid=SESS.hotelId; const admin=SESS.role==="ADMIN";
  const list=DB.reservations.filter(r=>admin||r.hotelId===hid).sort((a,b)=>(a.dateArrivee||"").localeCompare(b.dateArrivee||""));
  el("view").innerHTML=`<div class="card"><h3><span class="ic">📅</span>Réservations <span class="tag teal">${list.length}</span><span class="sp"></span><button class="btn sm" id="newR">+ Nouvelle réservation</button></h3>
    ${list.length?`<div class="tw"><table class="t"><thead><tr>${admin?"<th>Établissement</th>":""}<th>Client</th><th>Arrivée</th><th>Départ</th><th>Ch.</th><th>Statut</th><th></th></tr></thead><tbody>
      ${list.map(r=>{ const ht=hotelOf(r.hotelId); return `<tr>${admin?`<td>${ht?esc(ht.nom):""}</td>`:""}<td><b>${esc(r.nom)}</b> ${esc(r.prenom)}<div class="hint">${esc(r.tel||"")}</div></td><td>${fmtD(r.dateArrivee)}</td><td>${fmtD(r.dateDepart)}</td><td>${esc(r.chambre||"—")}</td>
        <td><span class="tag ${r.statut==='Honorée'?'ok':r.statut==='Annulée'?'bad':'info'}">${esc(r.statut)}</span></td>
        <td style="white-space:nowrap">${r.statut==="Confirmée"?`<button class="btn ok sm" data-arr="${r.id}">Arrivée ↦</button> `:""}<button class="btn ghost sm" data-delr="${r.id}">✕</button></td></tr>`;}).join("")}
    </tbody></table></div>`:`<div class="empty"><span class="big">📅</span>Aucune réservation enregistrée.</div>`}</div>`;
  $("#newR").onclick=()=>resaModal();
  $$("#view [data-arr]").forEach(b=>b.onclick=()=>resaToCheckin(b.dataset.arr));
  $$("#view [data-delr]").forEach(b=>b.onclick=()=>{ DB.reservations=DB.reservations.filter(x=>x.id!==b.dataset.delr); persist(); viewResa(); });
}
function resaModal(){
  const admin=SESS.role==="ADMIN";
  modal("Nouvelle réservation",`<form id="rf" class="form">
    ${admin?`<div class="f full"><label>Établissement</label><select id="r_hotel">${opt(DB.hotels.filter(h=>h.actif),DB.hotels[0].id,h=>h.id,h=>h.nom)}</select></div>`:""}
    <div class="f req"><label>Nom</label><input id="r_nom"></div><div class="f req"><label>Prénom</label><input id="r_prenom"></div>
    <div class="f"><label>Téléphone</label><input id="r_tel"></div><div class="f"><label>Chambre souhaitée</label><input id="r_chambre"></div>
    <div class="f req"><label>Date d'arrivée</label><input id="r_arr" type="date" value="${todayISO()}"></div>
    <div class="f"><label>Date de départ</label><input id="r_dep" type="date"></div></form>`,
    `<button class="btn sec" data-mclose="1">${t("cancel")}</button><button class="btn" id="rsave">${t("save")}</button>`);
  $("#rsave").onclick=()=>{ const g=(i)=>$("#r_"+i)?$("#r_"+i).value:""; if(!g("nom")||!g("prenom")||!g("arr")){toast(t("required"),"bad");return;}
    DB.reservations.unshift({id:uid("RV"),hotelId:admin?$("#r_hotel").value:SESS.hotelId,nom:g("nom").toUpperCase(),prenom:g("prenom"),tel:g("tel"),chambre:g("chambre"),dateArrivee:g("arr"),dateDepart:g("dep"),statut:"Confirmée"});
    persist(); logAudit("RESA","Réservation : "+g("nom")+" "+g("prenom")); closeModal(); toast("Réservation enregistrée","ok"); viewResa(); };
}
function resaToCheckin(id){ const r=DB.reservations.find(x=>x.id===id); if(!r)return; r.statut="Honorée"; persist(); go("checkin");
  setTimeout(()=>{ if($("#f_nom")){$("#f_nom").value=r.nom;$("#f_prenom").value=r.prenom;if(r.chambre&&$("#f_chambre"))$("#f_chambre").value=r.chambre;if(r.tel)$("#f_telephone").value=r.tel.replace(/^\+\d+\s*/,"");toast("Fiche pré-remplie depuis la réservation","ok");}},200); }
function stayExportData(rows){
  const head=["N° fiche","Établissement","Nom","Prénom","Sexe","Naissance","Nationalité","Type pièce","N° document","Expiration","Téléphone","E-mail","Chambre","Motif","Provenance","Destination","Entrée","Sortie","Départ prévu","Signalé"];
  const data=rows.map(s=>{const h=hotelOf(s.hotelId)||{};return [s.fiche,h.nom||"",s.nom,s.prenom,s.sexe,s.dateNaissance,natName(s.nationalite),docName(s.typeDoc),s.numDoc,s.dateExp||"",s.telephone,s.email,s.chambre,s.motif,s.provenance,s.destination,fmtDT(s.entree),fmtDT(s.sortie),s.departPrevu||"",s.signale?"OUI":"NON"];});
  return {head,rows:data};
}
/* ============ Fiche individuelle (modale + impression) ============ */
function openFiche(s){
  const ht=hotelOf(s.hotelId)||{};
  const hist=DB.stays.filter(x=>norm(x.numDoc)===norm(s.numDoc)&&norm(s.numDoc)).sort((a,b)=>(b.entree||"").localeCompare(a.entree||""));
  const kv=(l,v)=>`<div>${l}</div><div>${v||"—"}</div>`;
  const body=`
    <div style="display:flex;gap:16px;align-items:flex-start;flex-wrap:wrap">
      <div style="width:110px;height:140px;border:2px solid var(--acc);border-radius:8px;overflow:hidden;background:var(--head);display:flex;align-items:center;justify-content:center;color:var(--mut);font-size:11px;font-weight:700">${s.portrait?`<img src="${s.portrait}" style="width:100%;height:100%;object-fit:cover">`:"PHOTO"}</div>
      <div style="flex:1;min-width:220px">
        <div style="font-size:20px;font-weight:800">${esc(s.nom)} ${esc(s.prenom)}</div>
        <div class="hint" style="margin:2px 0 8px">Fiche n° <b style="color:var(--ink)">${esc(s.fiche)}</b> · ${statusTags(s)}</div>
        <div class="kv">
          ${kv("Sexe",s.sexe==="M"?"Masculin":s.sexe==="F"?"Féminin":"—")}${kv("Naissance",fmtD(s.dateNaissance)+(ageFrom(s.dateNaissance)?" ("+ageFrom(s.dateNaissance)+" ans)":""))}
          ${kv("Nationalité",esc(natName(s.nationalite)))}${kv("Pièce",esc(docName(s.typeDoc))+" · <b style='font-family:monospace'>"+esc(s.numDoc)+"</b>")}
          ${kv("Expiration",s.dateExp?fmtD(s.dateExp)+(s.dateExp<todayISO()?' <span class="tag warn">expirée</span>':""):"—")}${kv("Téléphone",esc(s.telephone))}
          ${kv("E-mail",esc(s.email))}${kv("Établissement",esc(ht.nom)+" · ch. "+esc(s.chambre))}
          ${kv("Motif",esc(s.motif))}${kv("Provenance → Destination",esc(s.provenance)+" → "+esc(s.destination))}
          ${kv("Entrée",fmtDT(s.entree))}${kv("Sortie",fmtDT(s.sortie))}${kv("Départ prévu",fmtD(s.departPrevu))}
        </div>
      </div>
    </div>
    ${s.photoDoc?`<hr class="sepv"><div class="hint" style="margin-bottom:4px">Pièce numérisée</div><img src="${s.photoDoc}" style="max-height:150px;border:1px solid var(--line);border-radius:6px">`:""}
    ${hist.length>1?`<hr class="sepv"><div class="hint" style="margin-bottom:6px">Historique national de ce document (${hist.length} séjours)</div>
      <div class="tw" style="max-height:200px"><table class="t"><thead><tr><th>Établissement</th><th>Entrée</th><th>Sortie</th><th>Ch.</th></tr></thead><tbody>
      ${hist.map(x=>`<tr><td>${esc((hotelOf(x.hotelId)||{}).nom||"")}</td><td>${fmtDT(x.entree)}</td><td>${fmtDT(x.sortie)}</td><td>${esc(x.chambre)}</td></tr>`).join("")}</tbody></table></div>`:""}`;
  const police=SESS.role==="ADMIN"||SESS.role==="POLICE";
  const foot=`<button class="btn sec" data-mclose="1">${t("close")}</button>
    ${police&&!s.signale?`<button class="btn warn" id="fAddW">🚨 Signaler</button>`:""}
    ${!s.sortie&&SESS.role!=="POLICE"?`<button class="btn ok" id="fOut">Enregistrer la sortie</button>`:""}
    <button class="btn" id="fPrint">🖨️ ${t("print")}</button>`;
  modal("Fiche de police",body,foot);
  if($("#fPrint")) $("#fPrint").onclick=()=>printFiche(s);
  if($("#fOut")) $("#fOut").onclick=()=>{ doCheckout(s.id); closeModal(); };
  if($("#fAddW")) $("#fAddW").onclick=()=>{ closeModal(); watchModal({nom:s.nom,prenom:s.prenom,numDoc:s.numDoc,nationalite:s.nationalite}); };
}
function printFiche(s){
  const ht=hotelOf(s.hotelId)||{};
  const row=(l,v)=>`<tr><td class="l">${l}</td><td>${v||"—"}</td></tr>`;
  $("#printArea").innerHTML=`
   <div class="pfiche">
    <div class="phead"><img src="${EMBLEM}"><div><div class="prep">RÉPUBLIQUE CENTRAFRICAINE</div><div class="pmin">Ministère de la Sécurité Publique — Police Nationale</div></div>
      <div style="margin-left:auto;text-align:right;font-size:11px">Fiche n°<br><b>${esc(s.fiche)}</b></div></div>
    <h2>Fiche individuelle de police — Contrôle national hôtelier</h2>
    <div class="pid"><div><div class="pname">${esc(s.nom)} ${esc(s.prenom)}</div><div>${esc(docName(s.typeDoc))} <b>${esc(s.numDoc)}</b> · ${esc(natName(s.nationalite))}</div><div>${esc(ht.nom)} — chambre ${esc(s.chambre)}</div></div>
      <div class="pphoto">${s.portrait?`<img src="${s.portrait}">`:"PHOTO"}</div></div>
    <table class="pt">
      ${row("Sexe",s.sexe==="M"?"Masculin":s.sexe==="F"?"Féminin":"")}${row("Date de naissance",fmtD(s.dateNaissance))}
      ${row("Nationalité",esc(natName(s.nationalite)))}${row("Expiration de la pièce",fmtD(s.dateExp))}
      ${row("Téléphone",esc(s.telephone))}${row("Adresse e-mail",esc(s.email))}
      ${row("Motif du séjour",esc(s.motif))}${row("Provenance",esc(s.provenance))}${row("Destination",esc(s.destination))}
      ${row("Date et heure d'entrée",fmtDT(s.entree))}${row("Date et heure de sortie",fmtDT(s.sortie))}${row("Départ prévu",fmtD(s.departPrevu))}
    </table>
    ${s.signale?`<div class="pflag">⚠ Correspondance avec le fichier des personnes signalées — Police Nationale notifiée</div>`:""}
    <div class="psign"><div>Le / La réceptionniste</div><div>Cachet de l'établissement</div></div>
    <div class="pfoot"><span>Document généré le ${fmtDT(now())}</span><span>SIGCH — Contrôle National Hôtelier</span></div>
   </div>`;
  logAudit("EXPORT","Impression fiche individuelle : "+s.nom+" "+s.prenom+" ("+s.numDoc+")");
  window.print();
}
/* ============ Scanner SecureScan X50 ============ */
let WS=null, WEDGE=null, SCAN_MODE=null;
function scannerInner(){
  return `<div class="scanbox"><div style="display:flex;align-items:center;gap:8px;margin-bottom:8px"><span class="dot" id="scDot"></span><span id="scMsg" style="font-size:12.5px;font-weight:600">Posez le document sur le lecteur : les champs se remplissent automatiquement.</span></div>
      <div style="display:flex;gap:7px;flex-wrap:wrap;align-items:center">
        <button class="btn sm" id="scConnect">🔌 Connecter le scanner</button>
        <input id="scUrl" value="ws://127.0.0.1:8288" style="flex:1;min-width:150px;padding:6px 9px;border:1px solid var(--line);border-radius:7px;font-family:monospace;font-size:12px;background:var(--field)">
        <button class="btn sec sm" id="scWedge">⌨ Émulation clavier</button>
      </div>
      <details style="margin-top:8px"><summary class="hint" style="cursor:pointer">Saisie manuelle de la bande MRZ</summary>
        <textarea class="mrz" id="scMrz" rows="3" spellcheck="false" placeholder="P<CAFKOSSI<<JEAN<BAPTISTE<<<<<<<<<<<<<<<<<<<&#10;CA1234567<8CAF8503121M3101012<<<<<<<<<<<<<<02"></textarea>
        <button class="btn sm" id="scParse" style="margin-top:6px">Analyser la MRZ</button></details>
    </div>`;
}
/* ============ OCR par photo (Tesseract — MRZ + zone visuelle) ============ */
let OCRIMG=null, _tessLoad=null, _ocrWorker=null, OCR_BUSY=false;
function ocrInner(){
  return `<div class="scanbox" style="border-color:var(--gold);background:var(--goldL)">
    <div class="hint" style="font-weight:700;margin-bottom:4px">1 · Capturer la pièce</div>
    <div id="ocrPrev" style="height:140px;border:1px dashed var(--line);border-radius:10px;background:var(--card);display:flex;align-items:center;justify-content:center;overflow:hidden;color:var(--mut);font-size:12px;margin-bottom:8px">Aperçu de la pièce</div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:7px">
      <button class="btn sm sec" id="ocrCam">📷 Photographier</button>
      <button class="btn sm sec" id="ocrImp">🖼️ Importer</button>
    </div>
    <input type="file" id="ocrFile" accept="image/*" capture="environment" class="hidden">
    <video id="ocrCamV" class="hidden" playsinline muted style="width:100%;border-radius:8px;margin-top:8px;max-height:220px;background:#000"></video>
    <div id="ocrCamCtl" class="hidden" style="margin-top:6px"><button class="btn sm" id="ocrShot">Capturer</button> <button class="btn sec sm" id="ocrCamStop">Fermer</button></div>
    <div class="hint" style="font-weight:700;margin:12px 0 4px">2 · Lire et remplir</div>
    <button class="btn gold" id="ocrRun" disabled style="width:100%">⚡ Lire la pièce et remplir les champs</button>
    <div style="display:flex;align-items:center;gap:8px;margin-top:8px"><span class="dot" id="ocrDot"></span><span id="ocrMsg" style="font-size:12px;color:var(--mut)"></span></div>
    <label class="hint" style="display:flex;align-items:center;gap:6px;cursor:pointer;margin-top:8px"><input type="checkbox" id="ocrMrzOnly" checked style="width:auto"> Cibler la bande MRZ (recommandé)</label>
    <div class="hint" style="margin-top:10px;border-top:1px solid var(--line);padding-top:8px">Moteur embarqué — fonctionne hors ligne. <a id="ocrCfg" style="cursor:pointer;text-decoration:underline">Source du moteur…</a></div>
  </div>`;
}
function ocrStatus(kind,msg){ const d=$("#ocrDot"),m=$("#ocrMsg"); if(d)d.className="dot "+(kind||""); if(m)m.textContent=msg; }
function ensureTesseract(){
  if(window.Tesseract) return Promise.resolve(window.Tesseract);
  if(_tessLoad) return _tessLoad;
  _tessLoad=new Promise((res,rej)=>{ const sc=document.createElement("script"); sc.src=CFG.ocr.lib; sc.async=true;
    sc.onload=()=>window.Tesseract?res(window.Tesseract):rej(new Error("Moteur OCR chargé mais indisponible."));
    sc.onerror=()=>{ _tessLoad=null; rej(new Error("Moteur OCR introuvable — connexion requise au 1er usage, ou configurez une source locale.")); };
    document.head.appendChild(sc); });
  return _tessLoad;
}
function ocrPreprocess(dataUrl,mrzOnly){
  return new Promise((res)=>{ const img=new Image();
    img.onload=()=>{ let sx=0,sy=0,sw=img.width,sh=img.height;
      if(mrzOnly){ sy=Math.round(img.height*0.68); sh=img.height-sy; } // bande MRZ en bas
      const scale=Math.min(3,Math.max(1,1600/sw)); const w=Math.round(sw*scale),h=Math.round(sh*scale);
      const c=document.createElement("canvas"); c.width=w; c.height=h; const x=c.getContext("2d");
      x.drawImage(img,sx,sy,sw,sh,0,0,w,h);
      try{ const d=x.getImageData(0,0,w,h),p=d.data; let sum=0; for(let i=0;i<p.length;i+=4){ const g=(p[i]*.3+p[i+1]*.59+p[i+2]*.11); p[i]=p[i+1]=p[i+2]=g; sum+=g; }
        const thr=(sum/(p.length/4))*0.82; for(let i=0;i<p.length;i+=4){ const v=p[i]<thr?0:255; p[i]=p[i+1]=p[i+2]=v; } x.putImageData(d,0,0);
      }catch(e){}
      res(c); };
    img.onerror=()=>res(null); img.src=dataUrl; });
}
function extractMrz(text){
  const raw=(text||"").toUpperCase().split(/\r?\n/).map(l=>l.replace(/\s/g,"").replace(/[^A-Z0-9<]/g,"")).filter(l=>l.length>=25);
  // garder les lignes de longueur MRZ plausible, de même gabarit
  const cand=raw.filter(l=>l.length>=28);
  if(cand.length>=2){ const td3=cand.filter(l=>l.length>=40); const td1=cand.filter(l=>l.length>=28&&l.length<40);
    if(td3.length>=2) return td3.slice(-2).join("\n");
    if(td1.length>=3) return td1.slice(-3).join("\n");
    if(td1.length>=2) return td1.slice(-2).join("\n");
    return cand.slice(-2).join("\n"); }
  return null;
}
function heuristicParse(text){
  const up=(text||"").toUpperCase(); const out={};
  const num=(up.match(/\b[A-Z0-9]{6,12}\b/g)||[]).sort((a,b)=>b.length-a.length)[0]; if(num)out.numDoc=num.replace(/[^A-Z0-9]/g,"");
  const dm=up.match(/\b(\d{2})[.\/ -](\d{2})[.\/ -](\d{4})\b/); if(dm)out.dateNaissance=dm[3]+"-"+dm[2]+"-"+dm[1];
  const nm=(text||"").split(/\n/).map(l=>l.trim()).filter(l=>/^[A-ZÀ-Ö' -]{4,}$/.test(l)&&l.split(" ").length<=4)[0]; if(nm)out.nom=nm;
  return out;
}
async function runOCR(){
  if(OCR_BUSY) return;
  if(!OCRIMG){ toast("Photographiez ou importez d'abord la pièce.","warn"); return; }
  OCR_BUSY=true; const btn=$("#ocrRun"); if(btn)btn.disabled=true;
  ocrStatus("wait","Préparation du moteur OCR…");
  let T; try{ T=await ensureTesseract(); }catch(e){ ocrStatus("err",e.message); toast(e.message,"bad","OCR"); OCR_BUSY=false; if(btn)btn.disabled=false; return; }
  try{
    const mrzOnly=$("#ocrMrzOnly")?$("#ocrMrzOnly").checked:true;
    if(!_ocrWorker){ ocrStatus("wait","Initialisation du moteur…"); _ocrWorker=await T.createWorker(CFG.ocr.langs,1,{workerPath:CFG.ocr.worker,corePath:CFG.ocr.core,langPath:CFG.ocr.lang,gzip:CFG.ocr.gzip===undefined?true:CFG.ocr.gzip}); }
    await _ocrWorker.setParameters({tessedit_char_whitelist:"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789<", tessedit_pageseg_mode:"6", preserve_interword_spaces:"0"});
    ocrStatus("wait","Lecture de la pièce…");
    let canvas=await ocrPreprocess(OCRIMG,mrzOnly);
    let txt=""; if(canvas){ const r=await _ocrWorker.recognize(canvas); txt=(r&&r.data&&r.data.text)||""; }
    let mrz=extractMrz(txt);
    // 2e passe sur toute l'image si rien en zone MRZ
    if(!mrz && mrzOnly){ canvas=await ocrPreprocess(OCRIMG,false); if(canvas){ const r2=await _ocrWorker.recognize(canvas); txt+="\n"+((r2&&r2.data&&r2.data.text)||""); mrz=extractMrz(txt); } }
    if(mrz){ const d=parseMRZ(mrz); if(d&&(d.numDoc||d.nom)){ fillForm(d); setDocImg(OCRIMG); beep();
      if(d.warn&&d.warn.length){ ocrStatus("wait","Lu — contrôle ICAO : vérifier "+d.warn.join(", ")+"."); toast("Chiffres de contrôle à vérifier : "+d.warn.join(", "),"warn","OCR MRZ"); }
      else { ocrStatus("on","Pièce lue (MRZ + contrôle ICAO) — champs remplis."); toast("Champs préremplis depuis la pièce","ok","OCR"); }
      OCR_BUSY=false; if(btn)btn.disabled=false; return; } }
    const g=heuristicParse(txt);
    if(g&&(g.nom||g.numDoc)){ fillForm(g); setDocImg(OCRIMG); ocrStatus("wait","Lu (zone visuelle) — MRZ non détectée, vérifiez les champs."); toast("Lecture partielle — vérifiez les champs","warn","OCR"); }
    else ocrStatus("err","Texte illisible — rapprochez l'appareil, à plat, bien éclairé, MRZ dans le cadre.");
  }catch(e){ ocrStatus("err","Échec de la lecture OCR — réessayez."); }
  OCR_BUSY=false; if(btn)btn.disabled=false;
}
function setDocImg(img){ PHOTODOC=img; const pv=$("#pvDoc"); if(pv) pv.innerHTML=`<img src="${img}" style="width:100%;height:100%;object-fit:contain">`; }
function setOcrImg(img){ downscaleImg(img,1400,1400,.85,(d)=>{ OCRIMG=d; PHOTODOC=d; const pv=$("#ocrPrev"); if(pv) pv.innerHTML=`<img src="${d}" style="width:100%;height:100%;object-fit:contain">`; const b=$("#ocrRun"); if(b)b.disabled=false; ocrStatus("","Pièce prête et enregistrée — cliquez « Lire la pièce » pour remplir les champs."); }); }
function bindOCR(){
  if(!$("#ocrRun")) return;
  let st=null;
  $("#ocrImp").onclick=()=>$("#ocrFile").click();
  $("#ocrFile").onchange=(e)=>{ const f=e.target.files[0]; if(!f)return; const r=new FileReader(); r.onload=()=>setOcrImg(r.result); r.readAsDataURL(f); e.target.value=""; };
  $("#ocrRun").onclick=runOCR;
  $("#ocrCam").onclick=()=>{ navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:"environment"}}}).then(s=>{ st=s; const v=$("#ocrCamV"); v.srcObject=s; v.play(); v.classList.remove("hidden"); $("#ocrCamCtl").classList.remove("hidden"); }).catch(()=>{ toast("Caméra indisponible — utilisez « Importer » (l'appareil photo s'ouvrira sur mobile).","warn"); $("#ocrFile").click(); }); };
  $("#ocrCamStop").onclick=()=>{ if(st)st.getTracks().forEach(t=>t.stop()); $("#ocrCamV").classList.add("hidden"); $("#ocrCamCtl").classList.add("hidden"); };
  $("#ocrShot").onclick=()=>{ const v=$("#ocrCamV"),c=document.createElement("canvas"); c.width=v.videoWidth;c.height=v.videoHeight; c.getContext("2d").drawImage(v,0,0); setOcrImg(c.toDataURL("image/jpeg",.9)); if(st)st.getTracks().forEach(t=>t.stop()); $("#ocrCamV").classList.add("hidden"); $("#ocrCamCtl").classList.add("hidden"); };
  $("#ocrCfg").onclick=()=>ocrConfigModal();
}
function ocrConfigModal(){
  const o=CFG.ocr;
  modal("Source du moteur OCR",`<p class="hint">Pour un fonctionnement 100 % hors ligne, hébergez Tesseract sur le serveur et indiquez ici des chemins locaux (ex. <code>./vendor/tesseract/…</code>).</p>
    <div class="form c1">
    <div class="f"><label>Bibliothèque (tesseract.min.js)</label><input id="oc_lib" value="${esc(o.lib)}" style="font-family:monospace;font-size:12px"></div>
    <div class="f"><label>Worker</label><input id="oc_worker" value="${esc(o.worker)}" style="font-family:monospace;font-size:12px"></div>
    <div class="f"><label>Cœur WASM</label><input id="oc_core" value="${esc(o.core)}" style="font-family:monospace;font-size:12px"></div>
    <div class="f"><label>Données de langue</label><input id="oc_lang" value="${esc(o.lang)}" style="font-family:monospace;font-size:12px"></div>
    </div>`,
    `<button class="btn sec" data-mclose="1">${t("cancel")}</button><button class="btn sec" id="ocReset">Valeurs par défaut</button><button class="btn" id="ocSave">${t("save")}</button>`);
  $("#ocSave").onclick=()=>{ const _lp=$("#oc_lang").value.trim(); CFG.ocr={lib:$("#oc_lib").value.trim(),worker:$("#oc_worker").value.trim(),core:$("#oc_core").value.trim(),lang:_lp,langs:"eng",gzip:/^https?:/i.test(_lp)}; saveCfg(); _tessLoad=null; _ocrWorker=null; delete window.Tesseract; closeModal(); toast("Source du moteur enregistrée","ok"); };
  $("#ocReset").onclick=()=>{ CFG.ocr=Object.assign({},OCR_DEFAULT); saveCfg(); _tessLoad=null; _ocrWorker=null; closeModal(); toast("Source réinitialisée","ok"); };
}
function scStatus(kind,msg){ const d=$("#scDot"),m=$("#scMsg"); if(d)d.className="dot "+(kind||""); if(m)m.textContent=msg; }
function applyScan(mrz,portrait,docimg){
  if(portrait&&$("#pvPortrait")){ PORTRAIT=portrait.startsWith("data:")?portrait:"data:image/jpeg;base64,"+portrait; $("#pvPortrait").innerHTML=`<img src="${PORTRAIT}" style="width:100%;height:100%;object-fit:cover">`; }
  if(docimg&&$("#pvDoc")){ PHOTODOC=docimg.startsWith("data:")?docimg:"data:image/jpeg;base64,"+docimg; $("#pvDoc").innerHTML=`<img src="${PHOTODOC}" style="width:100%;height:100%;object-fit:contain">`; }
  if(!mrz) return false;
  const d=parseMRZ(mrz);
  if(d){ fillForm(d); beep();
    if(d.warn&&d.warn.length){ scStatus("wait","Lu — contrôle ICAO : vérifier "+d.warn.join(", ")+"."); toast("Chiffres de contrôle à vérifier : "+d.warn.join(", "),"warn","Lecture MRZ"); }
    else scStatus("on","Document lu — champs remplis et contrôlés (ICAO).");
    return true;
  }
  scStatus("err","Lecture reçue mais MRZ non reconnue — repositionnez le document."); return false;
}
function bindScanner(){
  if(!$("#scConnect")) return;
  $("#scParse").onclick=()=>applyScan($("#scMrz").value,null,null);
  $("#scConnect").onclick=()=>{ if(SCAN_MODE==="ws"){ stopScanner(); return; } connectWS($("#scUrl").value.trim()); };
  $("#scWedge").onclick=()=>{ if(SCAN_MODE==="wedge"){ stopScanner(); return; } startWedge(); };
}
function connectWS(url){
  try{ const ws=new WebSocket(url); WS=ws; SCAN_MODE="ws"; $("#scConnect").textContent="Déconnecter";
    ws.onopen=()=>scStatus("on","Scanner connecté — en attente de document…");
    ws.onerror=()=>scStatus("err","Service introuvable — vérifiez le pont SecureScan sur ce poste.");
    ws.onclose=()=>{ if(SCAN_MODE==="ws"){ SCAN_MODE=null; if($("#scConnect"))$("#scConnect").textContent="🔌 Connecter le scanner"; scStatus("","Scanner déconnecté."); } };
    ws.onmessage=(ev)=>{ let mrz="",por=null,img=null; try{ const j=JSON.parse(ev.data); mrz=j.mrz||j.MRZ||j.codeline||""; por=j.portrait||j.face||null; img=j.image||j.document||null; }catch(e){ mrz=String(ev.data||""); } applyScan(mrz,por,img); };
  }catch(e){ scStatus("err","Adresse du scanner invalide."); }
}
function startWedge(){
  SCAN_MODE="wedge"; $("#scWedge").textContent="Arrêter l'écoute"; scStatus("wait","En écoute — passez le document sur le lecteur…");
  const st={lines:[],cur:"",timer:null};
  const parse=()=>{ if(st.cur.length>=28){st.lines.push(st.cur);st.cur="";} if(st.lines.length>=2){ if(applyScan(st.lines.join("\n"),null,null)){st.lines=[];stopScanner();return;} if(st.lines.length>=3)st.lines=[]; } };
  WEDGE=(e)=>{ if(e.key==="Escape"){stopScanner();return;} if(e.key==="Enter"){e.preventDefault();e.stopPropagation();parse();return;} const c=e.key&&e.key.length===1?e.key.toUpperCase():null; if(c&&/[A-Z0-9<]/.test(c)){e.preventDefault();e.stopPropagation();st.cur+=c;clearTimeout(st.timer);st.timer=setTimeout(parse,350);} };
  window.addEventListener("keydown",WEDGE,true);
}
function stopScanner(){
  if(WS){ try{WS.close();}catch(e){} WS=null; }
  if(WEDGE){ window.removeEventListener("keydown",WEDGE,true); WEDGE=null; }
  SCAN_MODE=null;
  if($("#scConnect"))$("#scConnect").textContent="🔌 Connecter le scanner";
  if($("#scWedge"))$("#scWedge").textContent="⌨ Émulation clavier";
  if($("#scDot"))scStatus("","Posez le document sur le lecteur : les champs se remplissent automatiquement.");
}
/* ============ Vue : Registre national (recherche) ============ */
/* ============ Vue : Classement des établissements ============ */
let RANK={period:30,sort:"stays"};
function viewRanking(){
  const cut = RANK.period ? Date.now()-RANK.period*864e5 : 0;
  const inPeriod=(s)=> s.entree && (!cut || new Date(s.entree).getTime()>=cut);
  let rows=DB.hotels.filter(h=>h.actif).map(h=>{
    const st=DB.stays.filter(s=>s.hotelId===h.id && inPeriod(s));
    const present=DB.stays.filter(s=>s.hotelId===h.id && !s.sortie).length;
    const foreign=st.filter(s=>s.nationalite && s.nationalite!=="CAF").length;
    const occ=h.chambres?Math.min(100,Math.round(present/h.chambres*100)):null;
    const nat={}; st.forEach(s=>{const k=s.nationalite||"??";nat[k]=(nat[k]||0)+1;});
    const topnat=Object.entries(nat).sort((a,b)=>b[1]-a[1]).slice(0,3).map(x=>x[0]);
    return {h,stays:st.length,present,foreign,occ,topnat};
  });
  const sorters={stays:(a,b)=>b.stays-a.stays||b.present-a.present,present:(a,b)=>b.present-a.present||b.stays-a.stays,occ:(a,b)=>(b.occ||0)-(a.occ||0)||b.stays-a.stays};
  rows.sort(sorters[RANK.sort]||sorters.stays);
  const maxStays=Math.max(1,...rows.map(r=>r.stays));
  const total=rows.reduce((a,r)=>a+r.stays,0);
  const leader=rows.find(r=>r.stays>0);
  const medal=(i)=>i===0?"🥇":i===1?"🥈":i===2?"🥉":"";
  const seg=(id,cur,opts)=>`<span class="seg sm" id="${id}">${opts.map(([v,l])=>`<button data-v="${v}" class="${String(cur)===String(v)?"on":""}">${l}</button>`).join("")}</span>`;
  const top3=rows.filter(r=>r.stays>0).slice(0,3);
  el("view").innerHTML=`
  <div class="grid g3" style="margin-bottom:18px">
    ${kpi(t("r_actifs"),rows.length,"",'blue',"hotels")}
    ${kpi(t("r_total"),total,RANK.period?RANK.period+" j":t("r_all"),"gold")}
    ${kpi(t("r_leader"),leader?medal(0):"—",leader?leader.h.nom:"","green")}
  </div>
  ${top3.length?`<div class="grid g3" style="margin-bottom:18px">${top3.map((r,i)=>`<div class="card" style="margin:0;border-top:3px solid ${i===0?"var(--gold)":i===1?"var(--mut)":"#b08445"}">
      <div style="display:flex;align-items:center;gap:10px"><div style="font-size:30px">${medal(i)}</div><div style="flex:1;min-width:0"><div style="font-family:var(--disp);font-weight:600;font-size:15px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(r.h.nom)}</div><div class="hint">${esc(r.h.quartier||r.h.ville)}</div></div></div>
      <div style="display:flex;gap:16px;margin-top:10px"><div><div style="font-family:var(--disp);font-size:24px;font-weight:600">${r.stays}</div><div class="hint">${t("r_stays")}</div></div>
        <div><div style="font-family:var(--disp);font-size:24px;font-weight:600">${r.present}</div><div class="hint">${t("r_present")}</div></div>
        ${r.occ!=null?`<div><div style="font-family:var(--disp);font-size:24px;font-weight:600">${r.occ}%</div><div class="hint">${t("r_occ")}</div></div>`:""}</div></div>`).join("")}</div>`:""}
  <div class="card"><h3><span class="ic">🏆</span>${t("r_title")}
    <span class="sp"></span>
    <span class="hint" style="margin-right:6px">${t("r_sort")}</span>${seg("rkSort",RANK.sort,[["stays",t("r_s_stays")],["present",t("r_s_present")],["occ",t("r_s_occ")]])}</h3>
    <div class="toolbar"><span class="hint">${t("r_period")} :</span>${seg("rkPer",String(RANK.period),[["7",t("r_7")],["30",t("r_30")],["90",t("r_90")],["0",t("r_all")]])}
      <span class="sp"></span>${exportBar("expRk")}</div>
    <div class="tw"><table class="t"><thead><tr><th style="width:52px">${t("r_rank")}</th><th>${t("r_etab")}</th><th class="n">${t("r_stays")}</th><th class="n">${t("r_present")}</th><th class="n">${t("r_occ")}</th><th class="n">${t("r_foreign")}</th><th>${t("r_topnat")}</th></tr></thead><tbody>
      ${rows.map((r,i)=>`<tr class="rowclick" data-hid="${r.h.id}">
        <td><b style="font-size:15px">${medal(i)||("#"+(i+1))}</b></td>
        <td><b>${esc(r.h.nom)}</b><div class="hint">${esc(r.h.ville)}${r.h.quartier?" · "+esc(r.h.quartier):""}${r.h.etoiles?" · "+"★".repeat(r.h.etoiles):""}</div></td>
        <td class="n"><div style="display:flex;align-items:center;gap:8px;justify-content:flex-end"><div class="bar" style="width:90px;height:8px;border-radius:5px;background:var(--rail);overflow:hidden"><i style="display:block;height:100%;width:${Math.round(r.stays/maxStays*100)}%;background:linear-gradient(90deg,var(--acc),var(--gold))"></i></div><b>${r.stays}</b></div></td>
        <td class="n">${r.present}</td>
        <td class="n">${r.occ!=null?r.occ+" %":"—"}</td>
        <td class="n">${r.foreign}${r.stays?` <span class="hint">(${Math.round(r.foreign/r.stays*100)}%)</span>`:""}</td>
        <td>${r.topnat.length?r.topnat.map(c=>`<span class="tag" style="margin:1px">${esc(c)}</span>`).join(""):'<span class="hint">—</span>'}</td>
      </tr>`).join("")||`<tr><td colspan="7"><div class="empty">${t("r_none")}</div></td></tr>`}
    </tbody></table></div></div>`;
  $$("#rkPer button").forEach(b=>b.onclick=()=>{RANK.period=+b.dataset.v;viewRanking();});
  $$("#rkSort button").forEach(b=>b.onclick=()=>{RANK.sort=b.dataset.v;viewRanking();});
  $$("#view [data-hid]").forEach(r=>r.onclick=()=>{ if(can("registry")){ Q=Object.assign(Q,{hotelId:r.dataset.hid}); go("registry"); } });
  bindExport("expRk",()=>({head:["Rang","Établissement","Ville","Quartier","Étoiles","Séjours (période)","Présents","Occupation %","Étrangers","Nat. dominantes"],
    rows:rows.map((r,i)=>[i+1,r.h.nom,r.h.ville,r.h.quartier||"",r.h.etoiles||"",r.stays,r.present,r.occ!=null?r.occ:"",r.foreign,r.topnat.join(" ")])}),"classement_etablissements","Classement des établissements");
}
/* ============ Vue : Carte par préfecture (présences, étrangers, alertes) ============ */
function viewPrefMap(){
  const present=scopeStays().filter(s=>!s.sortie);
  const agg={}; Object.keys(PREFECTURES).forEach(p=>agg[p]={present:0,foreign:0,alerts:0,hotels:0});
  DB.hotels.forEach(h=>{ if(agg[h.prefecture]) agg[h.prefecture].hotels++; });
  present.forEach(s=>{ const h=hotelOf(s.hotelId), p=h&&h.prefecture; if(agg[p]){ agg[p].present++; if(s.nationalite&&s.nationalite!=="CAF") agg[p].foreign++; } });
  DB.alerts.filter(a=>!a.traitee).forEach(a=>{ const h=hotelOf(a.hotelId), p=h&&h.prefecture; if(agg[p]) agg[p].alerts++; });
  const max=Math.max(1,...Object.keys(agg).map(p=>agg[p].present));
  const order=Object.keys(PREFECTURES).sort((a,b)=>agg[b].present-agg[a].present);
  const cells=order.map(p=>{ const a=agg[p], t2=a.present/max, bg=`rgba(31,132,198,${(0.07+0.73*t2).toFixed(3)})`, fg=t2>.5?"#fff":"var(--ink)";
    return `<div style="border:1px solid var(--line);border-radius:12px;padding:12px 13px;background:${bg};color:${fg};position:relative;min-height:84px;display:flex;flex-direction:column;justify-content:space-between">
      <div style="font-weight:700;font-size:12px;line-height:1.2">${esc(p)}</div>
      <div><span style="font-size:24px;font-weight:800">${a.present}</span> <span style="font-size:11px;opacity:.85">présents</span>${a.alerts?`<div style="font-size:11px;font-weight:700;margin-top:2px">🚨 ${a.alerts} alerte(s)</div>`:""}${a.foreign?`<div style="font-size:11px;opacity:.85">${a.foreign} étranger(s)</div>`:""}</div></div>`; }).join("");
  const tot={present:present.length,foreign:present.filter(s=>s.nationalite&&s.nationalite!=="CAF").length,alerts:DB.alerts.filter(a=>!a.traitee).length};
  el("view").innerHTML=`<div class="card"><h3><span class="ic">🗺️</span>Carte par préfecture — présences en temps réel<span class="sp"></span>
      <select id="pmHotel" class="noprint" style="margin-right:4px;max-width:200px">${DB.hotels.map(h=>`<option value="${h.id}">${esc(h.nom)}</option>`).join("")}</select><button class="btn sec sm" id="pmHotelRpt" style="margin-right:6px">🖨️ Rapport établissement</button>
      <button class="btn gold sm" id="rptDay">🖨️ Rapport du jour</button>${exportBar("expPM")}</h3>
    <div class="alertbar noprint" style="background:var(--brandL);border-color:var(--acc);color:var(--accInk)"><span class="big">📍</span><div style="flex:1"><b>${tot.present}</b> client(s) présent(s) sur le territoire · <b>${tot.foreign}</b> étranger(s) · <b>${tot.alerts}</b> alerte(s) active(s). Intensité = nombre de présents par préfecture.</div></div>
    <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px;margin-bottom:16px">${cells}</div>
    <div class="tw"><table class="t"><thead><tr><th>Préfecture</th><th>Établissements</th><th>Présents</th><th>Étrangers</th><th>Alertes</th></tr></thead><tbody>
      ${order.map(p=>`<tr><td><b>${esc(p)}</b></td><td>${agg[p].hotels}</td><td>${agg[p].present}</td><td>${agg[p].foreign}</td><td>${agg[p].alerts?`<span class="tag bad">${agg[p].alerts}</span>`:"0"}</td></tr>`).join("")}
    </tbody></table></div></div>`;
  $("#rptDay").onclick=reportDuJour;
  $("#pmHotelRpt").onclick=()=>reportHotel($("#pmHotel").value);
  bindExport("expPM",()=>({head:["Préfecture","Établissements","Présents","Étrangers","Alertes"],rows:order.map(p=>[p,agg[p].hotels,agg[p].present,agg[p].foreign,agg[p].alerts])}),"presence_par_prefecture","Présence par préfecture");
}
/* Rapport quotidien officiel (présents, entrées/sorties du jour) — généré à la demande. */
function reportDuJour(){ const today=todayISO();
  const present=DB.stays.filter(s=>!s.sortie);
  const inT=DB.stays.filter(s=>(s.entree||"").slice(0,10)===today);
  const outT=DB.stays.filter(s=>(s.sortie||"").slice(0,10)===today);
  const byH={}; DB.hotels.forEach(h=>byH[h.id]={nom:h.nom,pref:h.prefecture||"",present:0,in:0,out:0});
  present.forEach(s=>{ if(byH[s.hotelId]) byH[s.hotelId].present++; });
  inT.forEach(s=>{ if(byH[s.hotelId]) byH[s.hotelId].in++; });
  outT.forEach(s=>{ if(byH[s.hotelId]) byH[s.hotelId].out++; });
  const rows=Object.keys(byH).map(k=>byH[k]).filter(r=>r.present||r.in||r.out).sort((a,b)=>b.present-a.present).map(r=>[r.nom,r.pref,r.present,r.in,r.out]);
  rows.push(["TOTAL","",present.length,inT.length,outT.length]);
  const foreign=present.filter(s=>s.nationalite&&s.nationalite!=="CAF").length, al=DB.alerts.filter(a=>!a.traitee).length;
  tablePDF("Rapport quotidien — "+fmtD(today),["Établissement","Préfecture","Présents","Entrées (jour)","Sorties (jour)"],rows,"rapport_du_jour","Étrangers présents : "+foreign+" · Alertes actives : "+al);
}
/* Rapport officiel d'un établissement : clients présents + flux du jour. */
function reportHotel(hotelId){ const h=hotelOf(hotelId); if(!h){ toast("Établissement introuvable","bad"); return; }
  const today=todayISO(), stays=DB.stays.filter(s=>s.hotelId===hotelId);
  const present=stays.filter(s=>!s.sortie).sort((a,b)=>(b.entree||"").localeCompare(a.entree||""));
  const inT=stays.filter(s=>(s.entree||"").slice(0,10)===today).length;
  const outT=stays.filter(s=>(s.sortie||"").slice(0,10)===today).length;
  const foreign=present.filter(s=>s.nationalite&&s.nationalite!=="CAF").length;
  const head=["Nom","Prénom","Nationalité","Document","Chambre","Entrée","Départ prévu"];
  const rows=present.map(s=>[s.nom,s.prenom,natName(s.nationalite),(docName(s.typeDoc).split(" ")[0])+" "+s.numDoc,s.chambre,fmtDT(s.entree),s.departPrevu||"—"]);
  if(!rows.length) rows.push(["Aucun client présent","","","","","",""]);
  tablePDF("Rapport d'établissement — "+h.nom,head,rows,"rapport_"+(hnorm(h.nom)||"etablissement"),
    (h.ville||"")+(h.prefecture?" ("+h.prefecture+")":"")+" · Présents : "+present.length+" · Entrées du jour : "+inT+" · Sorties du jour : "+outT+" · Étrangers : "+foreign);
  logAudit("EXPORT","Rapport d'établissement imprimé : "+h.nom+" ("+present.length+" présents)");
}
/* ============ Vue : Régie fiscale (recettes, taxes, impôts) ============ */
let FIS={period:"jour",sort:"taxes"};
const FIS_MONTHS=["janv.","févr.","mars","avr.","mai","juin","juil.","août","sept.","oct.","nov.","déc."];
function fiscalWindowStart(period){ const n=new Date();
  if(period==="jour"){ n.setHours(0,0,0,0); return n.getTime(); }
  if(period==="semaine"){ n.setHours(0,0,0,0); n.setDate(n.getDate()-((n.getDay()+6)%7)); return n.getTime(); } // lundi
  if(period==="mois"){ return new Date(n.getFullYear(),n.getMonth(),1).getTime(); }
  if(period==="annee"){ return new Date(n.getFullYear(),0,1).getTime(); }
  return 0; } // cumul
function fiscalBuckets(unit){ const out=[], now=new Date();
  if(unit==="semaine"){ for(let i=11;i>=0;i--){ const d=new Date(now); d.setHours(0,0,0,0); d.setDate(d.getDate()-((d.getDay()+6)%7)-i*7); const e=new Date(d); e.setDate(e.getDate()+7); out.push({s:d.getTime(),e:e.getTime(),lab:d.getDate()+"/"+(d.getMonth()+1)}); } }
  else if(unit==="mois"){ for(let i=11;i>=0;i--){ const d=new Date(now.getFullYear(),now.getMonth()-i,1), e=new Date(d.getFullYear(),d.getMonth()+1,1); out.push({s:d.getTime(),e:e.getTime(),lab:FIS_MONTHS[d.getMonth()]+" "+String(d.getFullYear()).slice(2)}); } }
  else if(unit==="annee"||unit==="0"){ for(let i=4;i>=0;i--){ const y=now.getFullYear()-i, d=new Date(y,0,1), e=new Date(y+1,0,1); out.push({s:d.getTime(),e:e.getTime(),lab:""+y}); } }
  else { for(let i=13;i>=0;i--){ const d=new Date(now); d.setHours(0,0,0,0); d.setDate(d.getDate()-i); const e=new Date(d); e.setDate(e.getDate()+1); out.push({s:d.getTime(),e:e.getTime(),lab:d.getDate()+"/"+(d.getMonth()+1)}); } }
  return out; }
const FIS_UNITLABEL={jour:"jour",semaine:"semaine",mois:"mois",annee:"année","0":"année"};
function nightsInWindow(s,start,end){ const a=new Date(s.entree).getTime(); const b=(s.sortie?new Date(s.sortie):new Date()).getTime(); const lo=Math.max(a,start),hi=Math.min(b,end); if(hi<=lo)return 0; return Math.max(1,Math.ceil((hi-lo)/864e5)); }
function tarifOf(s){ return s.tarif!=null?s.tarif:roomTarif(s.hotelId,s.chambre); }
function viewFiscal(){
  const cfg=fiscalCfg(); const now0=Date.now();
  const start = fiscalWindowStart(FIS.period);
  const perLabel = {jour:"aujourd'hui",semaine:"cette semaine",mois:"ce mois",annee:"cette année","0":"cumul"}[FIS.period]||"";
  // calcul par établissement
  let rows=DB.hotels.map(h=>{
    const st=DB.stays.filter(s=>s.hotelId===h.id && s.entree);
    let nights=0,rec=0,sejours=0;
    st.forEach(s=>{ const n=nightsInWindow(s,start,now0); if(n>0){ nights+=n; rec+=tarifOf(s)*n; sejours++; } });
    const tva=rec*cfg.tva/100, sejour=nights*cfg.sejour, impot=rec*cfg.impot/100;
    return {h,sejours,nights,rec,tva,sejour,impot,taxes:tva+sejour+impot,ttc:rec+tva+sejour};
  }).filter(r=>r.sejours>0).sort((a,b)=>(b[FIS.sort]||0)-(a[FIS.sort]||0));
  const T=rows.reduce((o,r)=>{o.rec+=r.rec;o.tva+=r.tva;o.sejour+=r.sejour;o.impot+=r.impot;o.taxes+=r.taxes;o.ttc+=r.ttc;o.nights+=r.nights;return o;},{rec:0,tva:0,sejour:0,impot:0,taxes:0,ttc:0,nights:0});
  // recettes journalières (14 derniers jours) : revenu des nuitées actives par jour
  const buckets=fiscalBuckets(FIS.period);
  const bserie=buckets.map(bk=>DB.stays.reduce((a,s)=> s.entree ? a+tarifOf(s)*nightsInWindow(s,bk.s,Math.min(bk.e,now0)) : a, 0));
  const maxD=Math.max(1,...bserie); const unitLab=FIS_UNITLABEL[FIS.period]||"jour";
  const seg=(id,cur,opts)=>`<span class="seg sm" id="${id}">${opts.map(([v,l])=>`<button data-v="${v}" class="${String(cur)===String(v)?"on":""}">${l}</button>`).join("")}</span>`;
  el("view").innerHTML=`
  <div class="alertbar noprint" style="background:var(--brandL);border-color:var(--acc);color:var(--accInk)"><span class="big">🧾</span><div style="flex:1">Régie fiscale — contrôle des recettes et des taxes. Accès réservé : <b>${ROLE_LABEL[SESS.role]}</b>. Les établissements n'ont pas accès à ces données.</div></div>
  <div class="grid g4" style="margin-bottom:18px">
    ${kpi("Recettes HT ("+perLabel+")",money(T.rec),T.nights+" nuitées","blue")}
    ${kpi("TVA ("+cfg.tva+" %)",money(T.tva),"à reverser","gold")}
    ${kpi("Taxe de séjour",money(T.sejour),cfg.sejour.toLocaleString("fr-FR")+" F / nuitée","gold")}
    ${kpi("À verser à l'État",money(T.taxes),"TVA + taxe séjour + impôt","red")}
  </div>
  <div class="g2w">
    <div class="card"><h3><span class="ic">📈</span>Recettes par ${unitLab}<span class="hint" style="margin-left:auto">Total ${perLabel} : <b style="color:var(--ink)">${money(T.ttc)}</b> TTC</span></h3>
      <div class="flux">${bserie.map((v,i)=>`<div class="d" title="${buckets[i].lab} : ${money(v)}"><div class="pair"><i style="height:${Math.round(v/maxD*120)}px;width:${Math.max(8,Math.min(20,Math.floor(320/buckets.length)))}px"></i></div><em>${buckets[i].lab}</em></div>`).join("")}</div></div>
    <div class="card"><h3><span class="ic">⚖️</span>Barème des taxes de l'État</h3>
      <div class="form c1">
        <div class="f"><label>TVA (%)</label><input type="number" min="0" step="0.5" id="fx_tva" value="${cfg.tva}" ${readOnly()?"disabled":""}></div>
        <div class="f"><label>Taxe de séjour (FCFA / nuitée)</label><input type="number" min="0" step="100" id="fx_sejour" value="${cfg.sejour}" ${readOnly()?"disabled":""}></div>
        <div class="f"><label>Impôt sur les recettes (%)</label><input type="number" min="0" step="0.5" id="fx_impot" value="${cfg.impot}" ${readOnly()?"disabled":""}></div>
        ${readOnly()?`<div class="hint">Lecture seule (profil Auditeur).</div>`:`<button class="btn" id="fxSave">Enregistrer le barème</button>`}
      </div>
      <div class="hint" style="margin-top:8px">Barème appliqué à tous les établissements pour le calcul automatique des taxes et impôts.</div>
    </div>
  </div>
  <div class="card"><h3><span class="ic">🧾</span>Recettes et imposition par établissement
    <span class="sp"></span><span class="hint" style="margin-right:6px">Trier</span>${seg("fxSort",FIS.sort,[["taxes","À verser"],["rec","Recettes"],["ttc","TTC"]])}
    <button class="btn sec sm" id="fxExp" style="margin-left:8px">⬇ CSV</button><button class="btn sec sm" id="fxXls" style="margin-left:6px">⬇ Excel</button><button class="btn sec sm" id="fxPdf" style="margin-left:6px">🖨️ PDF</button></h3>
    <div class="toolbar"><span class="hint">Période</span>${seg("fxPer",FIS.period,[["jour","Jour"],["semaine","Semaine"],["mois","Mois"],["annee","Année"],["0","Cumul"]])}</div>
    <div class="flegend"><span><i style="background:var(--gold)"></i>Taxe de séjour</span><span><i style="background:var(--acc)"></i>TVA</span><span><i style="background:var(--bad)"></i>Impôt sur recettes</span></div>
    <div class="fsum"><div><div class="hint">Montant total à verser à l'État · ${perLabel}</div><div class="v">${money(T.taxes)}</div></div>
      <div style="flex:1;min-width:180px"><div class="fstack" style="height:20px">${T.taxes?`<i style="width:${T.sejour/T.taxes*100}%;background:var(--gold)"></i><i style="width:${T.tva/T.taxes*100}%;background:var(--acc)"></i><i style="width:${T.impot/T.taxes*100}%;background:var(--bad)"></i>`:""}</div>
        <div class="hint" style="margin-top:5px">Taxe séjour ${money(T.sejour)} · TVA ${money(T.tva)} · Impôt ${money(T.impot)} &nbsp;·&nbsp; Recettes HT ${money(T.rec)} · TTC ${money(T.ttc)} · ${T.nights} nuitées</div></div></div>
    ${rows.length? rows.map((r,i)=>{ const part=T.taxes?Math.round(r.taxes/T.taxes*100):0, den=r.taxes||1; return `<div class="frow ${i===0?'r1':''}">
      <div class="frank">${i<3?["🥇","🥈","🥉"][i]:("#"+(i+1))}</div>
      <div class="fname"><b>${esc(r.h.nom)}</b><div class="hint">${esc(r.h.ville)}${r.h.quartier?" · "+esc(r.h.quartier):""} · ${r.sejours} séj. · ${r.nights} nuitées · HT ${money(r.rec)}</div></div>
      <div class="fbar"><div class="fstack" title="Taxe séjour ${money(r.sejour)} · TVA ${money(r.tva)} · Impôt ${money(r.impot)}"><i style="width:${r.sejour/den*100}%;background:var(--gold)"></i><i style="width:${r.tva/den*100}%;background:var(--acc)"></i><i style="width:${r.impot/den*100}%;background:var(--bad)"></i></div>
        <div class="hint" style="margin-top:4px">Séjour ${money(r.sejour)} · TVA ${money(r.tva)} · Impôt ${money(r.impot)} · TTC ${money(r.ttc)}</div></div>
      <div class="famt"><div class="big">${money(r.taxes)}</div><div class="hint">à verser · ${part}% du total</div></div>
    </div>`;}).join("") : `<div class="empty"><span class="big">🧾</span>Aucune recette sur la période.</div>`}
  </div>`;
  $$("#fxPer button").forEach(b=>b.onclick=()=>{FIS.period=b.dataset.v;viewFiscal();});
  $$("#fxSort button").forEach(b=>b.onclick=()=>{FIS.sort=b.dataset.v;viewFiscal();});
  { const fsB=$("#fxSave"); if(fsB) fsB.onclick=()=>{ DB.fiscal={tva:+$("#fx_tva").value||0,sejour:+$("#fx_sejour").value||0,impot:+$("#fx_impot").value||0}; persist(); logAudit("FISCAL","Barème fiscal mis à jour (TVA "+DB.fiscal.tva+"%, séjour "+DB.fiscal.sejour+"F, impôt "+DB.fiscal.impot+"%)"); toast("Barème enregistré","ok"); viewFiscal(); }; }
  const fiscalData=()=>{ const head=["Établissement","Ville","Séjours","Nuitées","Recettes HT","Taxe séjour","TVA","Impôt","À verser à l'État","Recette TTC"];
    const data=rows.map(r=>[r.h.nom,r.h.ville,r.sejours,r.nights,Math.round(r.rec),Math.round(r.sejour),Math.round(r.tva),Math.round(r.impot),Math.round(r.taxes),Math.round(r.ttc)]);
    data.push(["TOTAL","",rows.reduce((a,r)=>a+r.sejours,0),T.nights,Math.round(T.rec),Math.round(T.sejour),Math.round(T.tva),Math.round(T.impot),Math.round(T.taxes),Math.round(T.ttc)]); return {head,data}; };
  $("#fxExp").onclick=()=>{ const d=fiscalData(); csvExport(d.data,d.head,"regie_fiscale_"+FIS.period+"_"+todayISO()+".csv"); logAudit("EXPORT","Export régie fiscale CSV ("+rows.length+" étab., "+FIS.period+")"); };
  $("#fxXls").onclick=()=>{ const d=fiscalData(); xlsExport(d.data,d.head,"regie_fiscale_"+FIS.period+"_"+todayISO(),"Régie fiscale — "+perLabel); logAudit("EXPORT","Export régie fiscale Excel ("+rows.length+" étab., "+FIS.period+")"); };
  $("#fxPdf").onclick=()=>fiscalPDF(rows,T,cfg,perLabel);
}
function fiscalPDF(rows,T,cfg,perLabel){
  const c=(n)=>money(n), td=(v,n)=>`<td style="border:1px solid #9aa;padding:3px 5px;${n?"text-align:right;white-space:nowrap":""}">${v}</td>`;
  $("#printArea").innerHTML=`<div class="pfiche" style="font-family:Arial,sans-serif;color:#15202e">
    <div class="phead" style="display:flex;align-items:center;gap:12px;border-bottom:2px solid #15639c;padding-bottom:8px">
      <img src="${EMBLEM}" style="width:54px;height:54px"><div><div style="font-weight:800;letter-spacing:1px">RÉPUBLIQUE CENTRAFRICAINE</div><div style="font-size:11px;color:#6b5a10;font-weight:700;text-transform:uppercase">Ministère de la Sécurité Publique · Direction Générale des Impôts et des Domaines</div></div>
      <div style="margin-left:auto;text-align:right;font-size:11px">Régie fiscale<br><b>Contrôle hôtelier</b></div></div>
    <h2 style="font-size:15px;text-transform:uppercase;letter-spacing:.5px;text-align:center;border-bottom:1px solid #15639c;padding-bottom:6px;margin:12px 0">Relevé des recettes et des taxes hôtelières</h2>
    <div style="display:flex;justify-content:space-between;font-size:11.5px;margin-bottom:8px"><div>Période : <b>${perLabel}</b></div><div>Barème : TVA ${cfg.tva}% · Taxe de séjour ${cfg.sejour.toLocaleString("fr-FR")} F/nuitée · Impôt ${cfg.impot}%</div></div>
    <table style="width:100%;border-collapse:collapse;font-size:10px">
      <thead><tr style="background:#eef2f7">${["Établissement","Séj.","Nuitées","Recettes HT","Taxe séjour","TVA","Impôt","À VERSER À L'ÉTAT","Recette TTC"].map((h,i)=>`<th style="border:1px solid #9aa;padding:4px 5px;${i?"text-align:right":"text-align:left"};text-transform:uppercase;font-size:9px">${h}</th>`).join("")}</tr></thead>
      <tbody>${rows.map(r=>`<tr>${td("<b>"+esc(r.h.nom)+"</b><br><span style='font-size:8px;color:#667'>"+esc(r.h.ville)+"</span>")}${td(r.sejours,1)}${td(r.nights,1)}${td(c(r.rec),1)}${td(c(r.sejour),1)}${td(c(r.tva),1)}${td(c(r.impot),1)}${td("<b>"+c(r.taxes)+"</b>",1)}${td(c(r.ttc),1)}</tr>`).join("")}</tbody>
      <tfoot><tr style="background:#eef2f7;font-weight:800">${td("TOTAL GÉNÉRAL")}${td(rows.reduce((a,r)=>a+r.sejours,0),1)}${td(T.nights,1)}${td(c(T.rec),1)}${td(c(T.sejour),1)}${td(c(T.tva),1)}${td(c(T.impot),1)}${td(c(T.taxes),1)}${td(c(T.ttc),1)}</tr></tfoot>
    </table>
    <div style="margin-top:10px;font-size:12px;border:2px solid #15639c;border-radius:4px;padding:8px 10px;display:flex;justify-content:space-between"><span>MONTANT TOTAL À VERSER À L'ÉTAT (TVA + taxe de séjour + impôt)</span><b style="font-size:14px">${c(T.taxes)}</b></div>
    <div class="psign" style="display:flex;justify-content:space-between;margin-top:36px;font-size:12px"><div style="width:42%;border-top:1px solid #15202e;padding-top:5px;text-align:center">Le Gestionnaire fiscal</div><div style="width:42%;border-top:1px solid #15202e;padding-top:5px;text-align:center">Visa de l'autorité</div></div>
    <div class="pfoot" style="display:flex;justify-content:space-between;font-size:9.5px;color:#6b7686;margin-top:16px"><span>Document généré le ${fmtDT(now())} par ${esc(SESS.nom)}</span><span>SIGCH — Régie fiscale · Contrôle National Hôtelier</span></div>
  </div>`;
  logAudit("EXPORT","Export PDF régie fiscale (période "+FIS.period+", à verser à l'État : "+money(T.taxes)+")");
  window.print();
}
let Q={texte:"",hotelId:"",ville:"",nat:"",statut:"",typeDoc:"",sexe:"",du:"",au:""};
function viewRegistry(){
  const villes=[...new Set(DB.hotels.map(h=>h.ville))].sort();
  el("view").innerHTML=`<div class="card"><h3><span class="ic">🔎</span>Recherche dans le registre national</h3>
    <div class="toolbar">
      <input id="q_texte" placeholder="Nom, prénom, n° doc, chambre, tél, e-mail…" style="flex:1;min-width:180px" value="${esc(Q.texte)}">
      <select id="q_hotelId"><option value="">${t("all")} établissements</option>${opt(DB.hotels,Q.hotelId,h=>h.id,h=>h.nom)}</select>
      <select id="q_ville"><option value="">${t("all")} villes</option>${villes.map(v=>`<option${v===Q.ville?" selected":""}>${esc(v)}</option>`).join("")}</select>
      <select id="q_nat"><option value="">Nationalité</option>${opt(NATIONALITES,Q.nat)}</select>
    </div>
    <div class="toolbar">
      <select id="q_statut"><option value="">Tout statut</option><option value="PRESENT"${Q.statut==="PRESENT"?" selected":""}>Présents</option><option value="SORTI"${Q.statut==="SORTI"?" selected":""}>Sortis</option><option value="SIGNALE"${Q.statut==="SIGNALE"?" selected":""}>Signalés</option></select>
      <select id="q_typeDoc"><option value="">Toute pièce</option>${opt(DOC_TYPES,Q.typeDoc)}</select>
      <select id="q_sexe"><option value="">Sexe</option><option value="M"${Q.sexe==="M"?" selected":""}>Masculin</option><option value="F"${Q.sexe==="F"?" selected":""}>Féminin</option></select>
      <label class="hint">Entré du</label><input id="q_du" type="date" value="${Q.du}"><label class="hint">au</label><input id="q_au" type="date" value="${Q.au}">
      <span class="sp"></span>
      <button class="btn sec sm" id="q_reset">${t("reset")}</button>${exportBar("expR")}
    </div>
    <div id="regRes"></div></div>`;
  const ids=["texte","hotelId","ville","nat","statut","typeDoc","sexe","du","au"];
  ids.forEach(k=>{ const e=$("#q_"+k); e.oninput=e.onchange=()=>{ Q[k]=e.value; REG_LIMIT=300; runRegistry(); }; });
  $("#q_reset").onclick=()=>{ Q={texte:"",hotelId:"",ville:"",nat:"",statut:"",typeDoc:"",sexe:"",du:"",au:""}; REG_LIMIT=300; viewRegistry(); };
  bindExport("expR",()=>stayExportData(filterRegistry()),"registre_recherche","Registre national");
  REG_LIMIT=300; runRegistry();
}
function filterRegistry(){
  const x=norm(Q.texte);
  return DB.stays.filter(s=>{ const h=hotelOf(s.hotelId)||{};
    const okT=!x||[s.nom,s.prenom,s.numDoc,s.chambre,s.telephone,s.email].some(v=>norm(v).includes(x));
    const okH=!Q.hotelId||s.hotelId===Q.hotelId;
    const okV=!Q.ville||h.ville===Q.ville;
    const okN=!Q.nat||norm(s.nationalite)===norm(Q.nat);
    const okS=!Q.statut||(Q.statut==="PRESENT"?!s.sortie:Q.statut==="SORTI"?!!s.sortie:s.signale);
    const okD=!Q.typeDoc||s.typeDoc===Q.typeDoc;
    const okX=!Q.sexe||s.sexe===Q.sexe;
    const okDu=!Q.du||(s.entree&&s.entree.slice(0,10)>=Q.du);
    const okAu=!Q.au||(s.entree&&s.entree.slice(0,10)<=Q.au);
    return okT&&okH&&okV&&okN&&okS&&okD&&okX&&okDu&&okAu;
  }).sort((a,b)=>(b.entree||"").localeCompare(a.entree||""));
}
let REG_LIMIT=300;
function runRegistry(){
  const r=filterRegistry(); const shown=Math.min(REG_LIMIT,r.length);
  const more=r.length>shown?`<div style="text-align:center;margin-top:10px"><button class="btn sec sm" id="regMore">Afficher plus (${r.length-shown} restants)</button></div>`:"";
  $("#regRes").innerHTML=`<div class="hint" style="margin:4px 0 8px">Affichage de ${shown} sur ${r.length} résultat(s)</div>${guestTable(r.slice(0,shown),{hotel:true,exit:true})}${more}`;
  bindGuestRows();
  const mb=$("#regMore"); if(mb) mb.onclick=()=>{ REG_LIMIT+=300; runRegistry(); };
  if(r.length) logAuditDebounced("RECHERCHE","Recherche registre national ("+r.length+" résultats)");
}
let logT=null; function logAuditDebounced(type,msg){ clearTimeout(logT); logT=setTimeout(()=>logAudit(type,msg),1500); }
/* ============ Vue : Personnes signalées ============ */
function viewWatch(){
  el("view").innerHTML=`<div class="grid g2" style="align-items:start">
    <div class="card"><h3><span class="ic">➕</span>Ajouter un signalement</h3>
      <form id="wf" class="form c1">
        <div class="f"><label>Nom</label><input id="w_nom"></div>
        <div class="f"><label>Prénom</label><input id="w_prenom"></div>
        <div class="f"><label>N° de document (si connu)</label><input id="w_numDoc" style="font-family:monospace"></div>
        <div class="f"><label>Date de naissance (requise pour la concordance par nom)</label><input id="w_dateNaissance" type="date"></div>
        <div class="f"><label>Nationalité</label><select id="w_nationalite"><option value="">—</option>${opt(NATIONALITES,"")}</select></div>
        <div class="f"><label>Motif / référence du mandat</label><input id="w_motif"></div>
        <div class="f"><label>Niveau</label><select id="w_niveau"><option value="ORANGE">ORANGE — vérification</option><option value="ROUGE">ROUGE — interpellation</option></select></div>
        <button class="btn red" type="submit">+ ${t("add")} au fichier</button>
      </form></div>
    <div class="card"><h3><span class="ic">🚨</span>Fichier des personnes signalées <span class="tag teal">${DB.watchlist.length}</span></h3>
      ${DB.watchlist.length?DB.watchlist.map(w=>`<div style="display:flex;gap:11px;align-items:center;padding:9px 0;border-bottom:1px solid var(--line)">
        <span class="tag ${w.niveau==='ROUGE'?'bad':'warn'}">${w.niveau}</span>
        <div style="flex:1"><b>${esc(w.nom)} ${esc(w.prenom)}</b> ${w.numDoc?`<span style="font-family:monospace;font-size:12px">(${esc(w.numDoc)})</span>`:""}<div class="hint">${esc(w.motif)} — ${esc(w.ajoutePar)}, ${fmtDT(w.date)}</div></div>
        <button class="btn ghost sm" data-delw="${w.id}">${t("del")}</button></div>`).join(""):`<div class="empty">Fichier vide.</div>`}</div></div>`;
  $("#wf").onsubmit=(e)=>{ e.preventDefault(); const g=(i)=>$("#w_"+i).value; if(!g("nom")){toast("Nom requis","bad");return;}
    if(!g("numDoc")&&!g("dateNaissance")){ toast("Indiquez le n° de document ou la date de naissance (concordance fiable).","warn"); return; }
    addWatch({nom:g("nom"),prenom:g("prenom"),numDoc:g("numDoc"),dateNaissance:g("dateNaissance"),nationalite:g("nationalite"),motif:g("motif"),niveau:g("niveau")}); viewWatch(); };
  $$("#view [data-delw]").forEach(b=>b.onclick=()=>{ const w=DB.watchlist.find(x=>x.id===b.dataset.delw); DB.watchlist=DB.watchlist.filter(x=>x.id!==b.dataset.delw); persist(); logAudit("FICHIER","Retrait du fichier des signalés : "+(w?w.nom+" "+w.prenom:"")); viewWatch(); });
}
function addWatch(d){
  const w=Object.assign({id:uid("W"),ajoutePar:SESS.role==="ADMIN"?"Administration":(SESS.dept||"Police Nationale"),date:now()},d); w.nom=(w.nom||"").toUpperCase();
  DB.watchlist.unshift(w); persist(); logAudit("FICHIER","Ajout au fichier des signalés : "+w.nom+" "+w.prenom+" ("+w.niveau+")");
  // rapprochement immédiat sur les présents
  const hit=DB.stays.filter(s=>!s.sortie && ((w.numDoc&&norm(s.numDoc)===norm(w.numDoc))||(norm(s.nom)===norm(w.nom)&&norm(s.prenom)===norm(w.prenom))));
  hit.forEach(s=>{ if(!s.signale){ s.signale=true; raiseAlert(s,w); } });
  toast("Signalement ajouté"+(hit.length?" — "+hit.length+" client(s) présent(s) correspond(ent) !":""),hit.length?"bad":"ok");
}
function watchModal(pre){
  modal("Signaler une personne",`<form id="wmf" class="form">
    <div class="f"><label>Nom</label><input id="wm_nom" value="${esc(pre.nom||"")}"></div><div class="f"><label>Prénom</label><input id="wm_prenom" value="${esc(pre.prenom||"")}"></div>
    <div class="f"><label>N° document</label><input id="wm_numDoc" value="${esc(pre.numDoc||"")}" style="font-family:monospace"></div>
    <div class="f"><label>Niveau</label><select id="wm_niveau"><option value="ORANGE">ORANGE — vérification</option><option value="ROUGE">ROUGE — interpellation</option></select></div>
    <div class="f full"><label>Motif / référence</label><input id="wm_motif"></div></form>`,
    `<button class="btn sec" data-mclose="1">${t("cancel")}</button><button class="btn red" id="wmSave">Signaler</button>`);
  $("#wmSave").onclick=()=>{ const g=(i)=>$("#wm_"+i).value; if(!g("nom")){toast("Nom requis","bad");return;} addWatch({nom:g("nom"),prenom:g("prenom"),numDoc:g("numDoc"),nationalite:pre.nationalite||"",motif:g("motif"),niveau:g("niveau")}); closeModal(); };
}
/* ============ Vue : Alertes ============ */
function viewAlerts(){
  const list=DB.alerts;
  el("view").innerHTML=`<div class="card"><h3><span class="ic">🔔</span>Alertes — correspondances au fichier des signalés</h3>
    ${list.length?list.map(a=>{ const h=hotelOf(a.hotelId)||{}; return `<div style="display:flex;gap:12px;align-items:center;padding:12px 14px;border-radius:11px;margin-bottom:9px;flex-wrap:wrap;background:${a.traitee?'var(--card)':'var(--badL)'};border:1px solid ${a.traitee?'var(--line)':'var(--bad)'}">
      <span class="tag ${a.niveau==='ROUGE'?'bad':'warn'}">${a.niveau}</span>
      <div style="flex:1;min-width:180px"><b>${esc(a.personne)}</b> <span style="font-family:monospace;font-size:12px">(${esc(a.numDoc)})</span><div class="hint">${esc(a.motif)} — détecté à <b>${esc(h.nom||a.hotelId)}</b> le ${fmtDT(a.date)}</div></div>
      ${a.traitee?`<span class="tag ok">Traitée</span>`:`<button class="btn sm" data-fichea="${a.stayId}">Voir la fiche</button>${readOnly()?"":` <button class="btn ok sm" data-ta="${a.id}">Marquer traitée</button>`}`}</div>`;}).join(""):`<div class="empty"><span class="big">🔕</span>Aucune alerte.</div>`}</div>`;
  $$("#view [data-ta]").forEach(b=>b.onclick=()=>{ const a=DB.alerts.find(x=>x.id===b.dataset.ta); if(a){a.traitee=true;persist();logAudit("ALERTE","Alerte traitée : "+a.personne);renderSide();viewAlerts();} });
  $$("#view [data-fichea]").forEach(b=>b.onclick=()=>{ const s=DB.stays.find(x=>x.id===b.dataset.fichea); if(s)openFiche(s); });
}
/* ============ Import d'établissements (liste / rapport) ============ */
const REPORT_HOTELS=[
  ["Hôtel Ledger Plaza","Bangui","Bangui"],["Hôtel Oubangui","Bangui","Bangui"],["JM Résidence","Bangui","Bangui"],
  ["Hôtel du Centre","Mambéré-Kadéï","Berbérati"],["AZIMUT","Bangui","Bangui"],["RENESSIOT","Bangui","Bangui"],
  ["National Hôtel","Bangui","Bangui"],["GUEZ SEJOUR","Bangui","Bangui"],["MERIDIEN 2","Bangui","Bangui"],
  ["COURONNE SUITE","Bangui","Bangui"],["RESIDENCE GILMAR","Bangui","Bangui"],["DEUX SAISON","Bangui","Bangui"],
  ["MERIDIEN 1","Bangui","Bangui"],["KITIKA","Bangui","Bangui"],["SAM HOTEL","Bangui","Bangui"],
  ["MOSSIAPA EMMANUEL","Bangui","Bangui"],["LA CASA","Bangui","Bangui"],["QUATRE SAISON","Bangui","Bangui"],
  ["MOTEL TODJOM","Bangui","Bangui"],["LEVY'S","Bangui","Bangui"],["RESISTENCE TA DOLI","Bangui","Bangui"],
  ["LA LUNA","Bangui","Bangui"],["MASSAO","Bangui","Bangui"],["WENDY","Bangui","Bangui"],
  ["MOTEL KOLONGO","Bangui","Bangui"],["BEL HOTEL","Bangui","Bangui"],["LE WEEKEND","Bangui","Bangui"],
  ["MOTEL GAD","Bangui","Bangui"],["LITE MOTEL","Bangui","Bangui"],["Hôtel SAMBA","Bangui","Bangui"]
];
/* Clé de rapprochement : minuscules, sans accents/ponctuation ni mots génériques, pour éviter les doublons. */
function hnorm(s){ return String(s||"").toLowerCase().normalize("NFD").replace(/[̀-ͯ]/g,"").replace(/[^a-z0-9 ]/g," ").split(/\s+/)
  .filter(w=>w&&!["hotel","motel","residence","resid","la","le","les","du","de","des","d","l","bangui","rca","centrafrique"].includes(w)).join(""); }
function hotelImportModal(){
  const pre=REPORT_HOTELS.map(r=>r.join(" | ")).join("\n");
  modal("Importer des établissements",`<div class="hint" style="margin-bottom:8px">Une ligne par établissement : <b>Nom | Préfecture | Ville</b>. Seuls les établissements absents du référentiel sont ajoutés (doublons ignorés). Liste pré-remplie depuis le rapport périodique.</div>
    <textarea id="himp_txt" style="width:100%;height:240px;font-family:monospace;font-size:12px;padding:8px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--ink)">${esc(pre)}</textarea>`,
    `<button class="btn sec" data-mclose="1">${t("cancel")}</button><button class="btn" id="himp_go">Importer les établissements</button>`);
  $("#himp_go").onclick=()=>{
    const lines=$("#himp_txt").value.split("\n").map(l=>l.trim()).filter(Boolean);
    const seen=new Set(DB.hotels.map(h=>hnorm(h.nom))); let added=0,skipped=0;
    lines.forEach(l=>{ const p=l.split("|").map(x=>x.trim()); const nom=p[0]; if(!nom) return;
      const pref=PREFECTURES[p[1]]?p[1]:"Bangui"; const ville=p[2]||p[1]||"Bangui"; const key=hnorm(nom);
      if(!key||seen.has(key)){ skipped++; return; } seen.add(key);
      DB.hotels.push({id:uid("H"),nom,prefecture:pref,ville,quartier:"",tel:"",chambres:20,etoiles:3,tarifBase:30000,actif:true}); added++; });
    if(added){ persist(); logAudit("REFERENTIEL","Import de "+added+" établissement(s)"+(skipped?" ("+skipped+" déjà présent(s))":"")); }
    toast(added+" établissement(s) importé(s)"+(skipped?" · "+skipped+" déjà présent(s)":""),added?"ok":"warn","Import du référentiel");
    closeModal(); viewHotels();
  };
}
/* ============ Vue : Établissements ============ */
function viewHotels(){
  el("view").innerHTML=`<div class="grid g2" style="align-items:start">
    <div class="card"><h3><span class="ic">🏨</span>Raccorder un établissement</h3>
      <form id="hf" class="form c1">
        <div class="f"><label>Nom de l'hôtel</label><input id="h_nom"></div>
        <div class="f"><label>Préfecture</label><select id="h_pref"><option value="">— Sélectionner —</option>${Object.keys(PREFECTURES).map(p=>`<option>${p}</option>`).join("")}</select></div>
        <div class="f"><label>Ville</label><select id="h_ville" disabled><option value="">— Sélectionner —</option></select></div>
        <div class="f"><label>Quartier</label><input id="h_quartier" list="dquart"><datalist id="dquart"></datalist></div>
        <div class="f"><label>Téléphone</label><input id="h_tel" placeholder="+236 …"></div>
        <div class="f"><label>Nombre de chambres</label><input id="h_chambres" type="number" min="1" value="20"></div>
        <div class="f"><label>Catégorie (étoiles)</label><select id="h_etoiles"><option>1</option><option>2</option><option selected>3</option><option>4</option><option>5</option></select></div>
        <hr class="sepv"><div class="hint" style="font-weight:700;text-transform:uppercase;letter-spacing:.4px">Tarifs des chambres (FCFA / nuit)</div>
        <div class="form c3" style="gap:10px 12px;margin:2px 0">
          <div class="f"><label>Standard</label><input id="h_tStd" type="number" min="0" value="28000"></div>
          <div class="f"><label>Double</label><input id="h_tDbl" type="number" min="0" value="45000"></div>
          <div class="f"><label>Suite</label><input id="h_tSte" type="number" min="0" value="75000"></div>
        </div>
        <div class="f"><label>Chambres par étage</label><input id="h_perFloor" type="number" min="1" value="10"></div>
        <div class="hint">Les chambres numérotées sont générées automatiquement par étage avec ces tarifs ; chaque chambre reste modifiable dans « Chambres &amp; tarifs ».</div>
        <hr class="sepv"><div class="hint" style="font-weight:700;text-transform:uppercase;letter-spacing:.4px">Compte de connexion de la réception</div>
        <div class="f"><label>Identifiant</label><input id="h_login" style="font-family:monospace"></div>
        <div class="f"><label>Mot de passe</label><input id="h_pass" style="font-family:monospace"></div>
        <button class="btn" type="submit">+ Raccorder l'établissement</button>
      </form></div>
    <div class="card"><h3><span class="ic">📋</span>Établissements raccordés <span class="tag teal">${DB.hotels.length}</span><span class="sp"></span><button class="btn sec sm" id="hImport">📋 Importer une liste</button></h3>
      ${DB.hotels.map(h=>{ const present=DB.stays.filter(s=>s.hotelId===h.id&&!s.sortie).length; return `<div style="display:flex;gap:11px;align-items:center;padding:10px 0;border-bottom:1px solid var(--line);flex-wrap:wrap">
        <div style="flex:1;min-width:160px"><b>${esc(h.nom)}</b> <span class="hint" style="font-family:monospace">${h.id}</span><div class="hint">${esc(h.ville)} — ${esc(h.quartier||"—")}${h.chambres?" · "+h.chambres+" ch.":""} · ${"★".repeat(h.etoiles||0)} · ${present} présent(s)</div></div>
        <span class="tag ${h.actif?'ok':'bad'}">${h.actif?'Actif':'Suspendu'}</span>
        <button class="btn ghost sm" data-togh="${h.id}">${h.actif?'Suspendre':'Réactiver'}</button></div>`;}).join("")}</div></div>`;
  $("#hImport").onclick=hotelImportModal;
  const pref=$("#h_pref"), ville=$("#h_ville"), quart=$("#dquart");
  pref.onchange=()=>{ const vs=PREFECTURES[pref.value]||[]; ville.disabled=!vs.length; ville.innerHTML=`<option value="">— Sélectionner —</option>`+vs.map(v=>`<option>${esc(v)}</option>`).join(""); };
  $("#hf").onsubmit=async(e)=>{ e.preventDefault(); const g=(i)=>$("#h_"+i).value;
    if(!g("nom")||!g("ville")){toast("Nom et ville requis","bad");return;}
    if(!g("login")||!g("pass")){toast("Créez l'identifiant et le mot de passe provisoire de la réception","bad");return;}
    if(DB.users.some(u=>u.login===g("login").trim())){toast("Cet identifiant existe déjà","bad");return;}
    if(!pwValid(g("pass"),g("login").trim())){toast(PW_RULE,"bad","Mot de passe trop faible");return;}
    const tStd=+g("tStd")||0, tDbl=+g("tDbl")||0, tSte=+g("tSte")||0, perFloor=Math.max(1,+g("perFloor")||10), nCh=+g("chambres")||0;
    const h={id:uid("H"),nom:g("nom"),prefecture:g("pref"),ville:g("ville"),quartier:g("quartier"),tel:g("tel"),chambres:nCh,etoiles:+g("etoiles"),tarifBase:tStd||30000,actif:true};
    const u={id:uid("U"),login:g("login").trim(),role:"HOTEL",nom:"Responsable — "+h.nom,hotelId:h.id,actif:true,mustChange:true,secFails:0}; await setPw(u,g("pass"));
    DB.hotels.push(h); DB.users.push(u);
    // génération des chambres numérotées par étage, avec tarif par type
    let c=0; const floors=Math.ceil(nCh/perFloor);
    for(let f=1;f<=floors&&c<nCh;f++){ for(let i=1;i<=perFloor&&c<nCh;i++){ const idx=c+1; const type=idx%4===0?"Suite":idx%3===0?"Double":"Standard"; const tarif=type==="Suite"?tSte:type==="Double"?tDbl:tStd;
      DB.rooms.push({id:uid("R"),hotelId:h.id,numero:(f*100+i).toString(),type,tarif,actif:true}); c++; } }
    persist(); logAudit("REFERENTIEL","Établissement raccordé : "+h.nom+" ("+h.ville+") — "+nCh+" chambres, compte « "+g("login")+" »");
    toast(h.nom+" raccordé — "+nCh+" chambres tarifées · réception : "+g("login"),"ok"); viewHotels(); };
  $$("#view [data-togh]").forEach(b=>b.onclick=()=>{ const h=hotelOf(b.dataset.togh); h.actif=!h.actif; persist(); logAudit("REFERENTIEL",(h.actif?"Réactivation":"Suspension")+" établissement : "+h.nom); viewHotels(); });
}
/* ============ Vue : Chambres & tarifs ============ */
function viewRooms(){
  const admin=SESS.role==="ADMIN"; const hid=admin?(viewRooms._h||DB.hotels[0].id):SESS.hotelId;
  const rooms=DB.rooms.filter(r=>r.hotelId===hid);
  const present=DB.stays.filter(s=>s.hotelId===hid&&!s.sortie);
  const occ=new Set(present.map(s=>s.chambre));
  el("view").innerHTML=`<div class="card"><h3><span class="ic">🗝️</span>Chambres & tarifs${admin?"":" — "+esc((hotelOf(hid)||{}).nom)}<span class="sp"></span>
      ${admin?`<select id="rh">${opt(DB.hotels,hid,h=>h.id,h=>h.nom)}</select>`:""}<button class="btn sm" id="newRoom">+ Chambre</button></h3>
    <div class="grid g3" style="margin-bottom:14px">${kpi("Chambres",rooms.length,"",'blue')}${kpi("Occupées",occ.size,"","red")}${kpi("Disponibles",rooms.filter(r=>r.actif&&!occ.has(r.numero)).length,"","green")}</div>
    <div class="tw"><table class="t"><thead><tr><th>N°</th><th>Type</th><th class="n">Tarif (FCFA)</th><th>État</th><th></th></tr></thead><tbody>
      ${rooms.sort((a,b)=>a.numero.localeCompare(b.numero,undefined,{numeric:true})).map(r=>`<tr><td><b>${esc(r.numero)}</b></td><td>${esc(r.type)}</td><td class="n">${r.tarif.toLocaleString("fr-FR")}</td>
        <td>${!r.actif?'<span class="tag">Hors service</span>':occ.has(r.numero)?'<span class="tag warn">Occupée</span>':'<span class="tag ok">Libre</span>'}</td>
        <td style="white-space:nowrap"><button class="btn ghost sm" data-editroom="${r.id}">✎ Tarif</button> <button class="btn ghost sm" data-togr="${r.id}">${r.actif?"Désactiver":"Activer"}</button> <button class="btn ghost sm" data-delroom="${r.id}">✕</button></td></tr>`).join("")||`<tr><td colspan="5"><div class="empty">Aucune chambre.</div></td></tr>`}
    </tbody></table>
    <div class="hint" style="margin-top:8px">Chaque établissement fixe librement le tarif par nuitée de ses chambres. Le tarif appliqué à un séjour est figé au moment de l'enregistrement ; la régie fiscale lit ces montants pour calculer les taxes et l'impôt.</div></div></div>`;
  if($("#rh")) $("#rh").onchange=()=>{ viewRooms._h=$("#rh").value; viewRooms(); };
  $("#newRoom").onclick=()=>roomModal(hid);
  $$("#view [data-editroom]").forEach(b=>b.onclick=()=>{ const r=DB.rooms.find(x=>x.id===b.dataset.editroom); if(r) roomModal(hid,r); });
  $$("#view [data-togr]").forEach(b=>b.onclick=()=>{ const r=DB.rooms.find(x=>x.id===b.dataset.togr); r.actif=!r.actif; persist(); viewRooms(); });
  $$("#view [data-delroom]").forEach(b=>b.onclick=()=>{ DB.rooms=DB.rooms.filter(x=>x.id!==b.dataset.delroom); persist(); viewRooms(); });
}
function roomModal(hid,room){
  const ed=!!room;
  modal(ed?"Modifier la chambre "+room.numero:"Ajouter une chambre",`<form id="rmf" class="form">
    <div class="f"><label>Numéro</label><input id="rm_num" value="${ed?esc(room.numero):""}" ${ed?"readonly":""}></div>
    <div class="f"><label>Type</label><select id="rm_type">${["Standard","Double","Suite","VIP"].map(x=>`<option${ed&&room.type===x?" selected":""}>${x}</option>`).join("")}</select></div>
    <div class="f"><label>Tarif par nuitée (FCFA)</label><input id="rm_tarif" type="number" min="0" step="500" value="${ed?room.tarif:28000}"></div></form>`,
    `<button class="btn sec" data-mclose="1">${t("cancel")}</button><button class="btn" id="rmSave">${t("save")}</button>`);
  $("#rmSave").onclick=()=>{ const n=$("#rm_num").value.trim(); if(!n){toast("Numéro requis","bad");return;} const tarif=+$("#rm_tarif").value||0; const type=$("#rm_type").value;
    if(ed){ room.type=type; room.tarif=tarif; logAudit("REFERENTIEL","Tarif chambre "+room.numero+" mis à jour : "+tarif.toLocaleString("fr-FR")+" F ("+(hotelOf(hid)||{}).nom+")"); }
    else { DB.rooms.push({id:uid("R"),hotelId:hid,numero:n,type,tarif,actif:true}); logAudit("REFERENTIEL","Chambre "+n+" ajoutée ("+(hotelOf(hid)||{}).nom+")"); }
    persist(); closeModal(); toast(ed?"Tarif mis à jour":"Chambre ajoutée","ok"); viewRooms(); };
}
/* ============ Vue : Comptes utilisateurs ============ */
function viewUsers(){
  const admin=SESS.role==="ADMIN";
  el("view").innerHTML=`<div class="grid g2" style="align-items:start">
    <div class="card"><h3><span class="ic">➕</span>Créer un compte</h3>
      <form id="uf" class="form c1">
        <div class="f"><label>Profil</label><select id="u_role"><option value="POLICE">Police nationale</option><option value="HOTEL">Responsable hôtel</option><option value="RECEPTION">Réceptionniste</option>${admin?'<option value="FISCAL">Gestionnaire fiscal</option><option value="AUDIT">Auditeur (lecture seule)</option><option value="ADMIN">Administrateur</option>':""}</select></div>
        <div class="f"><label>Nom complet / service</label><input id="u_nom"></div>
        <div class="f" id="uDeptWrap"><label>Direction / département</label><select id="u_dept">${DEPTS_POLICE.map(d=>`<option>${d}</option>`).join("")}</select></div>
        <div class="f hidden" id="uHotelWrap"><label>Hôtel rattaché</label><select id="u_hotel"><option value="">—</option>${opt(DB.hotels,"",h=>h.id,h=>h.nom)}</select></div>
        <div class="f"><label>Identifiant</label><input id="u_login" style="font-family:monospace"></div>
        <div class="f"><label>Mot de passe</label><input id="u_pass" style="font-family:monospace"></div>
        <button class="btn" type="submit">+ Créer le compte</button>
      </form></div>
    <div class="card"><h3><span class="ic">👥</span>Comptes existants <span class="tag teal">${DB.users.length}</span></h3>
      ${DB.users.map(u=>{ const h=u.hotelId?hotelOf(u.hotelId):null; return `<div style="display:flex;gap:10px;align-items:center;padding:9px 0;border-bottom:1px solid var(--line);flex-wrap:wrap">
        <span class="tag ${u.role==='ADMIN'?'gold':u.role==='POLICE'?'info':'teal'}">${ROLE_LABEL[u.role]}</span>
        <span style="font-family:monospace;font-weight:700">${esc(u.login)}</span>
        <span style="flex:1;color:var(--mut)">${esc(u.nom)}${h?" — "+esc(h.nom):""}${u.dept&&!h?'<div class="hint">'+esc(u.dept)+'</div>':""}</span>
        ${u.login!=="admin"&&(admin||u.role!=="ADMIN")?`<button class="btn ghost sm" data-delu="${u.id}">${t("del")}</button>`:`<span class="tag">protégé</span>`}</div>`;}).join("")}</div></div>`;
  const role=$("#u_role");
  const sync=()=>{ $("#uHotelWrap").classList.toggle("hidden",!(role.value==="HOTEL"||role.value==="RECEPTION")); $("#uDeptWrap").classList.toggle("hidden",role.value!=="POLICE"); };
  role.onchange=sync; sync();
  $("#uf").onsubmit=async(e)=>{ e.preventDefault(); const g=(i)=>$("#u_"+i)?$("#u_"+i).value:"";
    if(!g("login")||!g("pass")||!g("nom")){toast(t("required"),"bad");return;}
    if(DB.users.some(u=>u.login===g("login").trim())){toast("Identifiant déjà pris","bad");return;}
    if(!pwValid(g("pass"),g("login").trim())){toast(PW_RULE,"bad","Mot de passe trop faible");return;}
    const r=g("role"); if((r==="HOTEL"||r==="RECEPTION")&&!g("hotel")){toast("Sélectionnez l'hôtel rattaché","bad");return;}
    const u={id:uid("U"),login:g("login").trim(),role:r,nom:g("nom"),hotelId:(r==="HOTEL"||r==="RECEPTION")?g("hotel"):null,dept:r==="POLICE"?g("dept"):null,actif:true,mustChange:true,secFails:0}; await setPw(u,g("pass"));
    DB.users.push(u);
    persist(); logAudit("COMPTE","Compte créé : "+g("login")+" ("+ROLE_LABEL[r]+")"); toast("Compte créé : "+g("login")+" — mot de passe à changer à la 1re connexion","ok"); viewUsers(); };
  $$("#view [data-delu]").forEach(b=>b.onclick=()=>{ const u=DB.users.find(x=>x.id===b.dataset.delu); if(u.login==="admin")return; DB.users=DB.users.filter(x=>x.id!==b.dataset.delu); persist(); logAudit("COMPTE","Compte supprimé : "+u.login); viewUsers(); });
}
/* ============ Vue : Journal d'audit ============ */
let JF={texte:"",type:"",par:"",du:"",au:""};
function viewJournal(){
  const types=[...new Set(DB.journal.map(j=>j.type))].sort();
  const pars=[...new Set(DB.journal.map(j=>j.par).filter(Boolean))].sort();
  el("view").innerHTML=`<div class="card"><h3><span class="ic">📜</span>Journal d'audit <span class="tag teal">${DB.journal.length}</span><span class="sp"></span><button class="btn sec sm" id="jverify">🔒 Vérifier l'intégrité</button>${readOnly()?"":`<button class="btn red sm" id="jpurge" style="margin-left:6px">🗑 Purger</button>`}</h3>
    <div id="jintg"></div>
    <div class="toolbar">
      <input id="j_texte" placeholder="Rechercher…" style="flex:1;min-width:160px" value="${esc(JF.texte)}">
      <select id="j_type"><option value="">Tout type</option>${types.map(x=>`<option${x===JF.type?" selected":""}>${esc(x)}</option>`).join("")}</select>
      <select id="j_par"><option value="">Tout auteur</option>${pars.map(x=>`<option${x===JF.par?" selected":""}>${esc(x)}</option>`).join("")}</select>
      <input id="j_du" type="date" value="${JF.du}"><input id="j_au" type="date" value="${JF.au}">
      ${exportBar("expJ")}</div>
    <div id="jres"></div></div>`;
  ["texte","type","par","du","au"].forEach(k=>{ const e=$("#j_"+k); e.oninput=e.onchange=()=>{JF[k]=e.value;runJournal();}; });
  bindExport("expJ",()=>{ const r=filterJournal(); return {head:["Date","Type","Auteur","Rôle","Message"],rows:r.map(j=>[fmtDT(j.date),j.type,j.par,j.role,j.msg])}; },"journal_audit","Journal d'audit");
  { const jp=$("#jpurge"); if(jp) jp.onclick=()=>{ if(confirm("Purger tout le journal d'audit ? Action irréversible.")){ DB.journal=[]; logAudit("ADMIN","Journal purgé par l'administrateur"); viewJournal(); } }; }
  $("#jverify").onclick=()=>{ const r=auditVerify(); const box=$("#jintg");
    if(r.ok) box.innerHTML=`<div class="alertbar" style="background:var(--okL,#e6f7ee);border-color:var(--ok);color:#1a6b43;margin:6px 0 10px"><span class="big">🔒</span><div style="flex:1"><b>Intégrité vérifiée</b> — ${r.count} entrée(s) chaînée(s) cohérente(s)${r.unchained?` (${r.unchained} entrée(s) antérieure(s) non chaînée(s))`:""}.</div></div>`;
    else box.innerHTML=`<div class="alertbar" style="background:var(--badL);border-color:var(--bad);color:var(--bad);margin:6px 0 10px"><span class="big">⚠</span><div style="flex:1"><b>Altération détectée</b> — incohérence à l'entrée du ${fmtDT(r.at.date)} (${esc(r.at.type)} · ${esc(r.at.msg).slice(0,60)}).</div></div>`;
    logAudit("ADMIN","Vérification d'intégrité du journal : "+(r.ok?"conforme":"ALTÉRATION DÉTECTÉE")); };
  runJournal();
}
function filterJournal(){ const x=norm(JF.texte); return DB.journal.filter(j=>{
  return (!x||norm(j.msg+" "+j.par).includes(x)) && (!JF.type||j.type===JF.type) && (!JF.par||j.par===JF.par)
    && (!JF.du||j.date.slice(0,10)>=JF.du) && (!JF.au||j.date.slice(0,10)<=JF.au); }); }
function runJournal(){
  const r=filterJournal();
  const cls={ALERTE:"bad",ENTREE:"ok",SORTIE:"",EXPORT:"gold",RECHERCHE:"info",CONSULTATION:"",SESSION:"info",COMPTE:"warn",FICHIER:"bad",REFERENTIEL:"teal",SYNC:"info",ADMIN:"warn",RESA:"teal",SYSTEME:""};
  $("#jres").innerHTML=`<div class="hint" style="margin:4px 0 8px">${r.length} événement(s)</div><div class="tw"><table class="t"><thead><tr><th style="width:140px">Horodatage</th><th>Type</th><th>Message</th><th>Auteur</th></tr></thead><tbody>
    ${r.slice(0,500).map(j=>`<tr><td style="font-family:monospace;font-size:11.5px;white-space:nowrap">${fmtDT(j.date)}</td><td><span class="tag ${cls[j.type]||""}">${esc(j.type)}</span></td><td>${esc(j.msg)}</td><td class="hint">${esc(j.par)}</td></tr>`).join("")||`<tr><td colspan="4"><div class="empty">${t("none")}</div></td></tr>`}
  </tbody></table></div>`;
}
/* ============ Connecteurs : intégration & synchronisation des bases hôtelières ============ */
const CONN_DEFAULT_MAP={nom:"nom",prenom:"prenom",sexe:"sexe",dateNaissance:"naissance",nationalite:"nationalite",typeDoc:"typePiece",numDoc:"numeroPiece",chambre:"chambre",entree:"arrivee",sortie:"depart",motif:"motif",telephone:"telephone",email:"email"};
function connToISO(v){ if(!v) return ""; if(v instanceof Date) return v.toISOString(); const s=String(v).trim();
  if(/^\d{4}-\d{2}-\d{2}T/.test(s)) return s;
  if(/^\d{4}-\d{2}-\d{2}$/.test(s)) return s+"T12:00:00.000Z";
  const m=s.match(/^(\d{2})[\/.-](\d{2})[\/.-](\d{4})(?:[ T](\d{2}):(\d{2}))?/); if(m) return m[3]+"-"+m[2]+"-"+m[1]+"T"+(m[4]||"12")+":"+(m[5]||"00")+":00.000Z";
  const d=new Date(s); return isNaN(d)?"":d.toISOString(); }
function connNatCode(v){ if(!v)return""; const s=String(v).trim().toUpperCase(); if(NATIONALITES.some(n=>n[0]===s))return s; const f=NATIONALITES.find(n=>norm(n[1])===norm(s)); return f?f[0]:s.slice(0,3); }
function connDocCode(v){ if(!v)return"CNI"; const s=norm(v); if(s.includes("PASS"))return"PASSEPORT"; if(s.includes("SEJOUR"))return"CARTE_SEJOUR"; if(s.includes("LAISSEZ"))return"LAISSEZ_PASSER"; if(s.includes("CNI")||s.includes("IDENT"))return"CNI"; return "AUTRE"; }
function applyMapping(map,row){ map=map||CONN_DEFAULT_MAP; const o={}; Object.keys(map).forEach(k=>{ o[k]=row[map[k]]!==undefined?row[map[k]]:""; });
  o.nationalite=connNatCode(o.nationalite); o.typeDoc=connDocCode(o.typeDoc); o.entree=connToISO(o.entree); o.sortie=o.sortie?connToISO(o.sortie):null; o.dateNaissance=o.dateNaissance?connToISO(o.dateNaissance).slice(0,10):""; return o; }
/* Modèles de PMS : correspondance des champs pré-remplie selon le système source */
const PMS_PRESETS={
  sigch:{label:"Format SIGCH standard",map:CONN_DEFAULT_MAP,note:"Export générique recommandé (JSON/CSV)."},
  opera:{label:"Oracle Hospitality OPERA (OHIP)",map:{nom:"LastName",prenom:"FirstName",sexe:"Gender",dateNaissance:"BirthDate",nationalite:"Nationality",typeDoc:"DocumentType",numDoc:"DocumentNumber",chambre:"RoomNo",entree:"ArrivalDate",sortie:"DepartureDate",motif:"PurposeOfStay",telephone:"Phone",email:"Email"},note:"API OHIP /rsv/v1/hotels/.../reservations — réponses en anglais."},
  medialog:{label:"Medialog",map:{nom:"Nom",prenom:"Prenom",sexe:"Civilite",dateNaissance:"DateNaissance",nationalite:"Nationalite",typeDoc:"TypePiece",numDoc:"NumeroPiece",chambre:"Chambre",entree:"DateArrivee",sortie:"DateDepart",motif:"Motif",telephone:"Tel",email:"Email"},note:"Export fiches de police (champs en français)."},
  misterbooking:{label:"Misterbooking",map:{nom:"customer_lastname",prenom:"customer_firstname",sexe:"gender",dateNaissance:"birthdate",nationalite:"nationality",typeDoc:"id_type",numDoc:"id_number",chambre:"room",entree:"arrival",sortie:"departure",motif:"stay_reason",telephone:"phone",email:"email"},note:"API cloud — champs snake_case."},
  hotello:{label:"Hotello",map:{nom:"NomClient",prenom:"PrenomClient",sexe:"Sexe",dateNaissance:"Naissance",nationalite:"Pays",typeDoc:"TypeDocument",numDoc:"NoDocument",chambre:"NoChambre",entree:"Arrivee",sortie:"Depart",motif:"Motif",telephone:"Telephone",email:"Courriel"},note:"Export base locale."},
  cloudbeds:{label:"Cloudbeds",map:{nom:"guestLastName",prenom:"guestFirstName",sexe:"guestGender",dateNaissance:"guestBirthdate",nationalite:"guestNationality",typeDoc:"guestDocumentType",numDoc:"guestDocumentNumber",chambre:"roomName",entree:"startDate",sortie:"endDate",motif:"reasonOfStay",telephone:"guestPhone",email:"guestEmail"},note:"API getReservations — champs camelCase."},
  mews:{label:"Mews",map:{nom:"LastName",prenom:"FirstName",sexe:"Sex",dateNaissance:"BirthDate",nationalite:"NationalityCode",typeDoc:"IdentityDocumentType",numDoc:"IdentityDocumentNumber",chambre:"ResourceName",entree:"StartUtc",sortie:"EndUtc",motif:"PurposeOfStay",telephone:"Phone",email:"Email"},note:"Connector API reservations/getAll — dates UTC."},
  protel:{label:"protel",map:{nom:"Name",prenom:"FirstName",sexe:"Salutation",dateNaissance:"DateOfBirth",nationalite:"Nation",typeDoc:"IDType",numDoc:"IDNo",chambre:"Room",entree:"Arrival",sortie:"Departure",motif:"Purpose",telephone:"Phone",email:"Email"},note:"Export PMS protel."},
  csv:{label:"CSV / JSON générique",map:CONN_DEFAULT_MAP,note:"Fichier exporté périodiquement par l'hôtel."}
};
function demoSourceRows(hotelId,map){ // simule une base PMS, en nommant les champs selon la correspondance choisie
  map=map||CONN_DEFAULT_MAP; const today=todayISO();
  const base=[
    {nom:"NAKASSA",prenom:"Olivier",sexe:"M",dateNaissance:"1988-04-12",nationalite:"Centrafricaine",typeDoc:"CNI",numDoc:"CA7781203",chambre:"203",entree:today+" 09:15",sortie:"",motif:"Affaires",telephone:"+236 72 44 55",email:""},
    {nom:"ROSTOV",prenom:"Dmitri",sexe:"M",dateNaissance:"1979-09-30",nationalite:"Russe",typeDoc:"Passeport",numDoc:"72N4455120",chambre:"210",entree:today+" 11:40",sortie:"",motif:"Mission officielle",telephone:"+7 903 000 11",email:""},
    {nom:"EL HASSAN",prenom:"Yasmina",sexe:"F",dateNaissance:"1992-02-02",nationalite:"Marocaine",typeDoc:"Passeport",numDoc:"MA9981002",chambre:"118",entree:today+" 14:05",sortie:"",motif:"Conférence / séminaire",telephone:"+212 6 61 00",email:""},
    {nom:"OUEDRAOGO",prenom:"Salif",sexe:"M",dateNaissance:"1985-07-19",nationalite:"Burkinabè",typeDoc:"CNI",numDoc:"BF5540021",chambre:"305",entree:today+" 16:30",sortie:"",motif:"Commerce",telephone:"+226 70 00 22",email:""}
  ];
  return base.map((r,i)=>{ const o={id:hotelId+"-S"+(1001+i)}; Object.keys(map).forEach(k=>{ o[map[k]]=r[k]!==undefined?r[k]:""; }); return o; });
}
async function fetchSource(c){
  if(c.type==="demo") return demoSourceRows(c.hotelId,c.mapping);
  if(c.type==="api"||c.type==="agent"){
    if(!c.url) throw new Error("URL de la source non renseignée.");
    const res=await fetch(c.url,{headers:c.token?{"Authorization":"Bearer "+c.token,"Accept":"application/json"}:{"Accept":"application/json"}});
    if(!res.ok) throw new Error("HTTP "+res.status);
    const j=await res.json(); return Array.isArray(j)?j:(j.data||j.stays||j.sejours||j.records||j.clients||[]);
  }
  throw new Error("Type de connecteur inconnu.");
}
function connImport(c,rows){
  let add=0,upd=0,alerts=0;
  rows.forEach(r=>{ const srcId=r.id||r._id||r.uuid||null; const m=applyMapping(c.mapping,r);
    if(!m.numDoc||!m.nom) return;
    const entree=m.entree||now(); const ek=entree.slice(0,10);
    let s=DB.stays.find(x=>x.hotelId===c.hotelId && ((srcId&&x.srcId===srcId) || (norm(x.numDoc)===norm(m.numDoc) && (x.entree||"").slice(0,10)===ek)));
    if(s){ let ch=false; if(m.sortie&&s.sortie!==m.sortie){s.sortie=m.sortie;ch=true;} if(m.chambre&&s.chambre!==m.chambre){s.chambre=m.chambre;ch=true;} if(ch)upd++; return; }
    s={id:uid("S"),fiche:"CNH-"+new Date().getFullYear()+"-"+Math.floor(100000+Math.random()*900000),hotelId:c.hotelId,
      nom:String(m.nom).toUpperCase(),prenom:m.prenom||"",sexe:m.sexe==="F"?"F":m.sexe==="M"?"M":"",dateNaissance:m.dateNaissance||"",
      nationalite:m.nationalite||"",typeDoc:m.typeDoc||"CNI",numDoc:m.numDoc,chambre:m.chambre||"",motif:m.motif||"",telephone:m.telephone||"",email:m.email||"",
      provenance:m.provenance||"",destination:m.destination||"Bangui",entree,sortie:m.sortie||null,departPrevu:m.departPrevu||null,
      portrait:null,photoDoc:null,signale:false,reservationId:null,srcId,source:"sync:"+c.id,tarif:roomTarif(c.hotelId,m.chambre)};
    const w=watchMatch(s); DB.stays.unshift(s); add++;
    if(w){ s.signale=true; raiseAlert(s,w); alerts++; }
  });
  return {add,upd,alerts};
}
async function syncConnector(c,silent){
  try{ const rows=await fetchSource(c); const r=connImport(c,rows);
    c.lastSync=now(); c.lastCount=r.add+r.upd; c.lastError=null; persist();
    logAudit("SYNC","Synchronisation « "+c.nom+" » ("+(hotelOf(c.hotelId)||{}).nom+") : "+r.add+" ajout(s), "+r.upd+" mise(s) à jour"+(r.alerts?", "+r.alerts+" alerte(s)":""));
    if(!silent){ toast(r.add+" ajout(s) · "+r.upd+" mise(s) à jour"+(r.alerts?" · "+r.alerts+" alerte(s) !":""),r.alerts?"bad":"ok","Synchronisation « "+c.nom+" »"); renderSide(); }
    if(CURRENT==="connectors"&&!silent) viewConnectors();
    return r;
  }catch(e){ c.lastError=(e&&e.message)||"échec"; c.lastSync=now(); persist(); logAudit("SYNC","Échec de synchronisation « "+c.nom+" » : "+c.lastError);
    if(!silent){ toast("Échec : "+c.lastError,"bad","Synchronisation"); if(CURRENT==="connectors")viewConnectors(); } throw e; }
}
let CONN_TIMER=null;
function runDueConnectors(){ if(!DB.autosync||!SESS||!navigator.onLine) return; (DB.connectors||[]).forEach(c=>{ if(c.actif&&c.intervalMin>0){ const due=!c.lastSync||(Date.now()-new Date(c.lastSync).getTime()>=c.intervalMin*60000); if(due) syncConnector(c,true).catch(()=>{}); } }); }
function startAutoSync(){ stopAutoSync(); if(DB.autosync) CONN_TIMER=setInterval(runDueConnectors,60000); }
function stopAutoSync(){ if(CONN_TIMER){ clearInterval(CONN_TIMER); CONN_TIMER=null; } }
/* ============ Vue : Connecteurs ============ */
function viewConnectors(){
  const list=DB.connectors||[];
  const typeLabel={demo:"Démonstration (PMS simulé)",api:"API REST (JSON)",agent:"Agent local SIGCH-Connect"};
  el("view").innerHTML=`
  <div class="alertbar noprint" style="background:var(--brandL);border-color:var(--acc);color:var(--accInk)"><span class="big">🔌</span><div style="flex:1">Intégration des bases hôtelières existantes : chaque établissement connecte son système (PMS / API / agent local). Les séjours sont importés et <b>rapprochés automatiquement du fichier des personnes signalées</b>.</div>
    <label class="toggle ${DB.autosync?"on":""}" id="autoTog" title="Synchronisation automatique"><i></i></label></div>
  <div class="grid g2" style="align-items:start">
    <div class="card"><h3><span class="ic">➕</span>Déclarer un connecteur</h3>
      <form id="cf" class="form c1" autocomplete="off">
        <div class="f"><label>Établissement</label><select id="c_hotel">${opt(DB.hotels.filter(h=>h.actif),DB.hotels[0].id,h=>h.id,h=>h.nom)}</select></div>
        <div class="f"><label>Nom de la source</label><input id="c_nom" placeholder="PMS Opera, Medialog, base MySQL…"></div>
        <div class="f"><label>Type de connecteur</label><select id="c_type">
          <option value="api">API REST (JSON) — le PMS expose un point d'accès HTTPS</option>
          <option value="agent">Agent local SIGCH-Connect (lit la base sur site)</option>
          <option value="demo">Démonstration (PMS simulé)</option></select></div>
        <div class="f" id="cUrlWrap"><label>URL de la source (HTTPS)</label><input id="c_url" placeholder="https://pms.hotel.cf/api/sejours" style="font-family:monospace"></div>
        <div class="f" id="cTokWrap"><label>Jeton d'accès (optionnel)</label><input id="c_token" placeholder="Bearer token / clé API" style="font-family:monospace"></div>
        <div class="f"><label>Intervalle de synchronisation (minutes)</label><input id="c_int" type="number" min="1" value="10"></div>
        <div class="f"><label>Modèle de PMS (pré-remplit la correspondance)</label><select id="c_pms">${Object.keys(PMS_PRESETS).map(k=>`<option value="${k}">${esc(PMS_PRESETS[k].label)}</option>`).join("")}</select><div class="hint" id="c_pmsNote" style="margin-top:4px">${esc(PMS_PRESETS.sigch.note)}</div></div>
        <div class="f"><label>Correspondance des champs (JSON : champ SIGCH → champ source)</label><textarea id="c_map" class="mrz" style="font-family:var(--mono);color:var(--ink);background:var(--field);min-height:120px">${esc(JSON.stringify(CONN_DEFAULT_MAP,null,0).replace(/,/g,",\n "))}</textarea></div>
        <div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn" type="submit">+ Enregistrer le connecteur</button><button class="btn sec" type="button" id="cTest">Tester</button></div>
        <div id="cTestRes"></div>
      </form></div>
    <div class="card"><h3><span class="ic">🔌</span>Connecteurs déclarés <span class="tag teal">${list.length}</span></h3>
      ${list.length?list.map(c=>{ const h=hotelOf(c.hotelId)||{}; return `<div style="padding:11px 0;border-bottom:1px solid var(--line)">
        <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
          <span class="dot ${c.lastError?"err":c.actif?"on":""}"></span>
          <div style="flex:1;min-width:150px"><b>${esc(c.nom)}</b> <span class="tag">${typeLabel[c.type]||c.type}</span>${c.pms&&PMS_PRESETS[c.pms]?` <span class="tag teal">${esc(PMS_PRESETS[c.pms].label)}</span>`:""}<div class="hint">${esc(h.nom||c.hotelId)} · toutes les ${c.intervalMin} min · ${c.lastSync?("dernière sync "+fmtDT(c.lastSync)+" ("+c.lastCount+" enreg.)"):"jamais synchronisé"}${c.lastError?' · <span style="color:var(--bad)">'+esc(c.lastError)+'</span>':""}</div></div>
          <button class="btn sm" data-syncc="${c.id}">⟳ Synchroniser</button>
          <button class="btn ghost sm" data-togc="${c.id}">${c.actif?"Désactiver":"Activer"}</button>
          <button class="btn ghost sm" data-delc="${c.id}">✕</button></div></div>`;}).join(""):`<div class="empty"><span class="big">🔌</span>Aucun connecteur. Déclarez la source d'un établissement.</div>`}
      <hr class="sepv"><div class="hint" style="line-height:1.6"><b>Agent local SIGCH-Connect</b> : pour une base interne (MySQL, SQL Server, Access…), installez l'agent sur le réseau de l'hôtel ; il lit la base et expose un point HTTPS/WS que le SIGCH interroge. Aucune ouverture de la base vers l'extérieur.</div>
    </div></div>`;
  const type=$("#c_type"), upd=()=>{ const ap=type.value==="demo"; $("#cUrlWrap").classList.toggle("hidden",ap); $("#cTokWrap").classList.toggle("hidden",ap); };
  type.onchange=upd; upd();
  const pms=$("#c_pms"); if(pms) pms.onchange=()=>{ const pr=PMS_PRESETS[pms.value]; if(!pr)return; $("#c_map").value=JSON.stringify(pr.map,null,0).replace(/,/g,",\n "); $("#c_pmsNote").textContent=pr.note||""; if(!$("#c_nom").value && pms.value!=="sigch" && pms.value!=="csv") $("#c_nom").value="PMS "+pr.label; };
  $("#autoTog").onclick=()=>{ DB.autosync=!DB.autosync; persist(); startAutoSync(); logAudit("SYNC","Synchronisation automatique "+(DB.autosync?"activée":"désactivée")); viewConnectors(); };
  const readMap=()=>{ try{ return JSON.parse($("#c_map").value); }catch(e){ return null; } };
  const readForm=()=>({hotelId:$("#c_hotel").value,nom:$("#c_nom").value.trim(),type:$("#c_type").value,pms:$("#c_pms")?$("#c_pms").value:"sigch",url:$("#c_url").value.trim(),token:$("#c_token").value.trim(),intervalMin:Math.max(1,+$("#c_int").value||10),mapping:readMap()});
  $("#cTest").onclick=async()=>{ const d=readForm(); if(!d.mapping){toast("JSON de correspondance invalide","bad");return;}
    $("#cTestRes").innerHTML=`<div class="hint" style="margin-top:8px">Test en cours…</div>`;
    try{ const rows=await fetchSource(d); const sample=(rows||[]).slice(0,3).map(r=>applyMapping(d.mapping,r));
      $("#cTestRes").innerHTML=`<div class="hint" style="margin-top:8px;color:var(--ok);font-weight:600">✓ ${rows.length} enregistrement(s) lus. Aperçu mappé :</div><pre style="background:var(--head);border:1px solid var(--line);border-radius:8px;padding:8px;font-size:11px;overflow:auto;max-height:160px">${esc(JSON.stringify(sample,null,2))}</pre>`;
    }catch(e){ $("#cTestRes").innerHTML=`<div class="hint" style="margin-top:8px;color:var(--bad);font-weight:600">Échec : ${esc((e&&e.message)||"")}</div>`; } };
  $("#cf").onsubmit=(e)=>{ e.preventDefault(); const d=readForm();
    if(!d.nom){toast("Nom de la source requis","bad");return;}
    if(!d.mapping){toast("Correspondance JSON invalide","bad");return;}
    if(d.type!=="demo"&&!d.url){toast("URL de la source requise","bad");return;}
    const c=Object.assign({id:uid("C"),actif:true,lastSync:null,lastCount:0,lastError:null},d);
    DB.connectors.push(c); persist(); logAudit("SYNC","Connecteur déclaré : "+c.nom+" ("+(hotelOf(c.hotelId)||{}).nom+")");
    toast("Connecteur enregistré — lancez une 1re synchronisation","ok"); viewConnectors(); };
  $$("#view [data-syncc]").forEach(b=>b.onclick=()=>{ const c=DB.connectors.find(x=>x.id===b.dataset.syncc); if(c){ b.disabled=true; b.textContent="…"; syncConnector(c,false).finally(()=>{ if(CURRENT==="connectors")viewConnectors(); }); } });
  $$("#view [data-togc]").forEach(b=>b.onclick=()=>{ const c=DB.connectors.find(x=>x.id===b.dataset.togc); c.actif=!c.actif; persist(); viewConnectors(); });
  $$("#view [data-delc]").forEach(b=>b.onclick=()=>{ DB.connectors=DB.connectors.filter(x=>x.id!==b.dataset.delc); persist(); viewConnectors(); });
}
/* ============ Vue : Synchronisation ============ */
function viewSync(){
  el("view").innerHTML=`<div class="grid g2" style="align-items:start">
    <div class="card"><h3><span class="ic">🔄</span>Synchronisation avec le serveur central</h3>
      <div style="display:flex;align-items:center;gap:8px;background:var(--okL);color:var(--ok);border-radius:9px;padding:9px 12px;font-weight:600;margin-bottom:12px"><span class="dot on"></span>Mémoire locale active</div>
      <div class="kv" style="margin-bottom:12px"><div>Dernière synchronisation</div><div>${DB.lastSync?fmtDT(DB.lastSync):"jamais"}</div>
        <div>Séjours en base</div><div>${DB.stays.length}</div><div>Établissements</div><div>${DB.hotels.length}</div><div>Comptes</div><div>${DB.users.length}</div></div>
      <div class="form c1"><div class="f"><label>Serveur central</label><input id="syncUrl" value="/api/db" readonly style="font-family:monospace"></div>
        <button class="btn" id="syncGo">⇅ Synchroniser maintenant</button><div id="syncMsg"></div></div>
    </div>
    <div class="card"><h3><span class="ic">💾</span>Sauvegarde locale</h3>
      <p class="hint">Pendant les tests, toutes les données sont conservées dans ce navigateur et restituées au rechargement. Exportez-les pour les transférer ou les archiver.</p>
      <div class="form c1"><button class="btn gold" id="dbExp">⬇ Exporter la base (JSON)</button>
        <button class="btn sec" id="dbImpBtn">⬆ Importer une base</button><input type="file" id="dbImp" accept="application/json" class="hidden">
        <hr class="sepv"><div class="hint" style="font-weight:700;text-transform:uppercase;letter-spacing:.4px">Clients de test</div>
        <div class="form c3" style="gap:8px 10px;align-items:end">
          <div class="f full"><label>Établissement cible</label><select id="genHotel"><option value="">Tous les établissements</option>${opt(DB.hotels,"",h=>h.id,h=>h.nom)}</select></div>
          <div class="f"><label>Nombre de clients</label><input id="genN" type="number" min="1" value="520"></div>
          <div class="f" style="grid-column:span 2"><button class="btn sec" id="dbGen" style="width:100%">👥 Générer les clients de test</button></div>
        </div>
        <hr class="sepv"><div class="hint" style="font-weight:700;text-transform:uppercase;letter-spacing:.4px">Maintenance</div>
        <div class="form c3" style="gap:8px 10px;align-items:end">
          <div class="f"><label>Archiver les séjours clôturés de plus de (jours)</label><input id="purgeDays" type="number" min="30" value="180"></div>
          <div class="f" style="grid-column:span 2"><button class="btn sec" id="dbPurge" style="width:100%">🧹 Purger les séjours clôturés anciens</button></div>
        </div>
        <button class="btn red" id="dbReset" style="margin-top:10px">Réinitialiser les données locales</button></div></div></div>`;
  $("#syncGo").onclick=async()=>{ $("#syncMsg").innerHTML=`<div class="hint" style="margin-top:8px">Connexion…</div>`;
    try{ await pushCentral(true); await pullCentral(false);
      $("#syncMsg").innerHTML=`<div style="margin-top:8px;color:var(--ok);font-weight:600">✓ Synchronisé avec le serveur central (/api/db).</div>`; toast("Synchronisé","ok"); }
    catch(e){ $("#syncMsg").innerHTML=`<div style="margin-top:8px;color:var(--bad);font-weight:600">Serveur central injoignable — les données restent en mémoire locale.</div>`; } };
  $("#dbExp").onclick=()=>{ dlBlob(new Blob([JSON.stringify(dbSanitized(),null,2)],{type:"application/json"}),"sigch_base_"+todayISO()+".json"); logAudit("EXPORT","Export de la base locale (JSON, sans mots de passe en clair ni jetons)"); toast("Sauvegarde exportée — contient les comptes (hachés). À conserver en lieu sûr.","warn","Donnée sensible"); };
  $("#dbImpBtn").onclick=()=>$("#dbImp").click();
  $("#dbImp").onchange=(e)=>{ const f=e.target.files[0]; if(!f)return; const r=new FileReader(); r.onload=()=>{ try{ const d=JSON.parse(r.result); if(!d.hotels||!d.stays)throw 0; DB=d; persist(); logAudit("SYNC","Import d'une base externe (JSON)"); toast("Base importée","ok"); renderSide(); viewSync(); }catch(err){ toast("Fichier JSON invalide","bad"); } }; r.readAsText(f); };
  $("#dbGen").onclick=()=>{ const hid=$("#genHotel").value; const n=Math.max(1,+$("#genN").value||520);
    const hs=hid?DB.hotels.filter(h=>h.id===hid):DB.hotels; if(!hs.length){toast("Établissement introuvable","bad");return;}
    const cible=hid?(hotelOf(hid)||{}).nom:"tous les établissements";
    const c=genClients(n,hs,DB.rooms); DB.stays.unshift(...c); persist(); logAudit("SYSTEME","Génération de "+n+" clients de test — "+cible);
    toast(n+" clients ajoutés à "+cible+" (total : "+DB.stays.length+" séjours)","ok"); renderSide(); viewSync(); };
  $("#dbPurge").onclick=()=>{ const days=Math.max(30,+$("#purgeDays").value||180); const cut=daysAgo(days,0).slice(0,10);
    const before=DB.stays.length; DB.stays=DB.stays.filter(s=>!(s.sortie && (s.sortie.slice(0,10)<cut))); const removed=before-DB.stays.length;
    if(!removed){ toast("Aucun séjour clôturé de plus de "+days+" jours.","warn"); return; }
    persist(); logAudit("SYSTEME","Purge de "+removed+" séjour(s) clôturé(s) de plus de "+days+" jours"); toast(removed+" séjour(s) clôturé(s) purgé(s).","ok"); renderSide(); viewSync(); };
  $("#dbReset").onclick=()=>{ if(confirm("Réinitialiser toutes les données locales ? Les enregistrements de test seront perdus.")){ DB=seed(); persist(); toast("Données réinitialisées","ok"); renderSide(); viewSync(); } };
}
/* ============ Vue : Paramètres ============ */
function viewSettings(){
  const row=(label,ctrl)=>`<div style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:11px 0;border-bottom:1px solid var(--line)"><span style="font-weight:600">${label}</span><div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;justify-content:flex-end">${ctrl}</div></div>`;
  const seg=(id,cur,opts)=>`<span class="seg" id="${id}">${opts.map(([v,l])=>`<button data-v="${v}" class="${cur===v?"on":""}">${l}</button>`).join("")}</span>`;
  el("view").innerHTML=`<div class="grid g2" style="align-items:start">
    <div class="card"><h3><span class="ic">🎨</span>Apparence</h3>
      ${row("Thème",seg("setTheme",CFG.theme,[["light","Clair"],["dark","Sombre"]]))}
      ${row("Couleur d'accent",["ciel","or","ardoise","bordeaux","azur"].map(a=>`<span class="swatch ${CFG.accent===a?"on":""}" data-acc="${a}" style="background:${{ciel:"#1f84c6",or:"#a9791a",ardoise:"#3f5366",bordeaux:"#8e2b38",azur:"#1f6f9c"}[a]}"></span>`).join(""))}
      ${row("Langue de l'interface",seg("setLang",CFG.lang,[["fr","FR"],["en","EN"],["ru","RU"]]))}
    </div>
    <div style="display:flex;flex-direction:column;gap:18px">
    <div class="card" style="margin:0"><h3><span class="ic">🔔</span>Comportement</h3>
      ${row("Son des alertes",`<button class="toggle ${CFG.sound?"on":""}" id="setSound"><i></i></button>`)}
      <div style="padding:11px 0"><div class="hint" style="line-height:1.6">Profil connecté : <b style="color:var(--ink)">${esc(SESS.nom)}</b> · ${ROLE_LABEL[SESS.role]}<br>
        Version SIGCH 2.0 · Base centrale (/api/db) + cache local. Les réglages sont mémorisés sur ce poste.</div></div>
      <button class="btn sec sm" id="setReset" style="margin-top:4px">Rétablir les réglages par défaut</button>
    </div>
    <div class="card" style="margin:0"><h3><span class="ic">🔐</span>Sécurité</h3>
      ${row("Déconnexion automatique",seg("setIdle",String(CFG.idleMin==null?15:CFG.idleMin),[["5","5 min"],["15","15 min"],["30","30 min"],["0","Désactivée"]]))}
      ${row("Protection",`<span class="hint" style="text-align:right">${CRYPTO_OK?"Mots de passe hachés (PBKDF2·SHA-256)":"Hachage indisponible (contexte non sécurisé)"}<br>Verrouillage après ${MAX_FAILS} échecs</span>`)}
      <div style="padding:11px 0"><button class="btn sm" id="setPw">Changer mon mot de passe</button></div>
      <div class="hint" style="line-height:1.6">${PW_RULE}</div>
    </div></div></div>`;
  $$("#setTheme button").forEach(b=>b.onclick=()=>{CFG.theme=b.dataset.v;saveCfg();viewSettings();});
  $$("#setLang button").forEach(b=>b.onclick=()=>{CFG.lang=b.dataset.v;saveCfg();renderSide();renderTop();viewSettings();});
  $$("#view [data-acc]").forEach(s=>s.onclick=()=>{CFG.accent=s.dataset.acc;saveCfg();viewSettings();});
  $("#setSound").onclick=()=>{CFG.sound=!CFG.sound;saveCfg();if(CFG.sound)beep();viewSettings();};
  $$("#setIdle button").forEach(b=>b.onclick=()=>{CFG.idleMin=+b.dataset.v;saveCfg();startIdle();viewSettings();});
  $("#setPw").onclick=()=>{ const u=DB.users.find(x=>x.id===SESS.id); if(u)pwChangeModal(u,false); };
  $("#setReset").onclick=()=>{ Object.assign(CFG,{theme:"light",lang:"fr",accent:"ciel",sound:true,idleMin:15}); saveCfg(); startIdle(); renderSide();renderTop(); viewSettings(); };
}
/* ============ Vue : Aide ============ */
function viewHelp(){
  el("view").innerHTML=`<div class="grid g2" style="align-items:start">
    <div class="card"><h3><span class="ic">🖨️</span>Brancher le scanner SecureScan X50</h3>
      <ol style="line-height:1.8;padding-left:18px;margin:0">
        <li><b>Mode service local</b> (recommandé) : installez le pont <code>pont-securescan-x50.js</code> sur le poste de réception (Node.js, <code>npm install ws chokidar</code>), lancez-le, puis cliquez « Connecter le scanner » (ws://127.0.0.1:8288). La bande MRZ, la photo et le scan sont transmis automatiquement.</li>
        <li><b>Mode émulation clavier</b> : réglez le lecteur en « clavier », cliquez « Émulation clavier » et passez le document.</li>
        <li><b>OCR par photo</b> (sans matériel, PC / smartphone / tablette) : onglet « OCR par photo » → photographiez ou importez la pièce, bande MRZ dans le cadre, puis « Lire la pièce ». Le moteur embarqué lit la MRZ et préremplit les champs. Hors ligne : via « Source du moteur… », indiquez des chemins locaux (Tesseract hébergé sur le serveur).</li>
        <li><b>Contrôle ICAO 9303</b> : à chaque lecture (scanner ou OCR), les chiffres de contrôle (n° de document, naissance, expiration) sont recalculés ; toute incohérence est signalée.</li>
      </ol></div>
    <div class="card"><h3><span class="ic">ℹ️</span>À propos</h3>
      <div class="kv"><div>Application</div><div>SIGCH — Contrôle National Hôtelier</div>
        <div>Version</div><div>2.0 (Next.js · serveur central)</div>
        <div>Autorité</div><div>Ministère de la Sécurité Publique — DGPN</div>
        <div>Données</div><div>Base centrale partagée (/api/db) avec cache local</div>
        <div>Sécurité</div><div>CSP stricte · moteur OCR optionnel (hébergeable en local)</div>
        <div>Hors ligne</div><div>Fonctionne sans connexion (cache applicatif + moteur OCR) après installation ; l'indicateur en haut affiche l'état du réseau</div></div>
      <hr class="sepv">
      <div class="hint" style="line-height:1.7">Profils : <b>Administrateur</b> (accès complet), <b>Police</b> (registre national, signalements, alertes), <b>Responsable hôtel</b> et <b>Réceptionniste</b> (enregistrement, présents, départs, réservations de leur établissement).</div>
    </div></div>`;
}
/* ============ Ergonomie : animations douces + trace de souris ============ */
(function(){
  const st=document.createElement("style"); st.textContent=`
  /* Entrée de vue */
  @keyframes ergoIn{from{opacity:0;transform:translateY(9px)}to{opacity:1;transform:none}}
  #view>*{animation:ergoIn .30s cubic-bezier(.2,.75,.3,1) both}
  /* Cartes et éléments interactifs : léger relief au survol */
  .card{transition:transform .18s cubic-bezier(.2,.75,.3,1),box-shadow .18s}
  .card:hover{transform:translateY(-2px);box-shadow:var(--shadow2,0 12px 30px rgba(20,60,95,.14))}
  .btn{position:relative;overflow:hidden}
  .btn:active{transform:translateY(1px) scale(.985)}
  .nav a{transition:background .14s,color .14s,transform .14s}
  .nav a:hover{transform:translateX(2px)}
  .tr-row,tbody tr{transition:background .12s}
  /* Animation à l'arrivée de la souris sur une « case » (champ, tuile, ligne) */
  @keyframes ergoCase{0%{box-shadow:0 0 0 0 var(--brandL)}100%{box-shadow:0 0 0 3px var(--brandL)}}
  .f input,.f select,.f textarea,input[list],#view input[type=text],#view input[type=search],#view input[type=number],#view input:not([type]){transition:border-color .16s,box-shadow .18s,background .16s}
  .f input:hover,.f select:hover,.f textarea:hover,input[list]:hover{border-color:var(--brand);animation:ergoCase .22s ease-out forwards}
  .kpi:hover,.statchip:hover{animation:ergoCase .2s ease-out}
  tbody tr:hover{background:var(--brandL)}
  /* Ondulation au clic */
  @keyframes ergoRipple{to{transform:scale(1);opacity:0}}
  .ergo-ripple{position:absolute;border-radius:50%;background:rgba(255,255,255,.45);transform:scale(0);opacity:.5;pointer-events:none;animation:ergoRipple .55s ease-out forwards}
  /* Trace de souris (discrète) */
  #ergoGlow{position:fixed;top:0;left:0;width:18px;height:18px;margin:-9px 0 0 -9px;border-radius:50%;
    background:radial-gradient(circle,rgba(31,132,198,.5) 0%,rgba(31,132,198,.16) 50%,transparent 72%);
    pointer-events:none;z-index:99998;opacity:0;transition:opacity .25s,width .18s,height .18s,margin .18s;will-change:transform}
  #ergoGlow.on{opacity:.3}
  #ergoGlow.hot{width:30px;height:30px;margin:-15px 0 0 -15px;opacity:.42}
  .ergo-trail{position:fixed;top:0;left:0;width:5px;height:5px;margin:-2.5px 0 0 -2.5px;border-radius:50%;
    background:var(--brand);pointer-events:none;z-index:99997;opacity:.18;transition:opacity .5s ease-out,transform .5s ease-out;will-change:transform,opacity}
  @media (prefers-reduced-motion:reduce){ #view>*{animation:none} .card:hover{transform:none} .nav a:hover{transform:none} .f input:hover,.f select:hover,.kpi:hover,.statchip:hover{animation:none} }
  `; document.head.appendChild(st);

  const reduce=window.matchMedia&&matchMedia("(prefers-reduced-motion:reduce)").matches;
  const fine=window.matchMedia&&matchMedia("(pointer:fine)").matches;

  /* Ondulation au clic sur les boutons (toujours, même tactile) */
  document.addEventListener("pointerdown",(e)=>{ if(reduce) return; const b=e.target&&e.target.closest?e.target.closest(".btn"):null; if(!b) return;
    try{ const r=b.getBoundingClientRect(); const d=Math.max(r.width,r.height)*1.1; const sp=document.createElement("span"); sp.className="ergo-ripple";
      sp.style.width=sp.style.height=d+"px"; sp.style.left=(e.clientX-r.left-d/2)+"px"; sp.style.top=(e.clientY-r.top-d/2)+"px";
      b.appendChild(sp); setTimeout(()=>sp.remove(),600); }catch(_){}
  },true);

  /* Halo + traînée (souris fine uniquement, respecte reduce-motion) */
  if(fine && !reduce){
    const glow=document.createElement("div"); glow.id="ergoGlow"; document.body.appendChild(glow);
    let tx=0,ty=0,gx=0,gy=0,shown=false,lastX=0,lastY=0,raf=0;
    const INTER='a,button,input,select,textarea,.kpi,.statchip,.card,[role=button],.seg button,.nav a';
    function loop(){ gx+=(tx-gx)*.2; gy+=(ty-gy)*.2; glow.style.transform=`translate(${gx}px,${gy}px)`; raf=requestAnimationFrame(loop); }
    function spawnTrail(x,y){ const t=document.createElement("div"); t.className="ergo-trail"; t.style.transform=`translate(${x}px,${y}px)`; document.body.appendChild(t);
      requestAnimationFrame(()=>{ t.style.opacity="0"; t.style.transform=`translate(${x}px,${y}px) scale(.3)`; }); setTimeout(()=>t.remove(),520); }
    window.addEventListener("pointermove",(e)=>{ if(e.pointerType==="touch") return; tx=e.clientX; ty=e.clientY;
      if(!shown){ shown=true; glow.classList.add("on"); gx=tx; gy=ty; if(!raf) loop(); }
      const dx=tx-lastX,dy=ty-lastY; if(dx*dx+dy*dy>520){ lastX=tx; lastY=ty; spawnTrail(tx,ty); }
    },{passive:true});
    window.addEventListener("pointerover",(e)=>{ const hot=e.target&&e.target.closest?e.target.closest(INTER):null; glow.classList.toggle("hot",!!hot); },{passive:true});
    window.addEventListener("pointerleave",()=>{ glow.classList.remove("on"); shown=false; });
    document.addEventListener("visibilitychange",()=>{ if(document.hidden){ glow.classList.remove("on"); shown=false; } });
  }
})();
/* ============ Styles d'impression + zone fiche ============ */
(function(){ const st=document.createElement("style"); st.textContent=`
#printArea{display:none}
@media print{
 #login,#app,#modalBack,#toasts,#sideBack{display:none!important}
 #printArea{display:block!important}
 @page{size:A4;margin:12mm}
 .pfiche{font-family:Arial,sans-serif;color:#15202e}
 .phead{display:flex;align-items:center;gap:12px;border-bottom:2px solid #101c2b;padding-bottom:8px}
 .phead img{width:54px;height:54px}
 .prep{font-weight:800;letter-spacing:1px}.pmin{font-size:11px;color:#6b5a10;font-weight:700;text-transform:uppercase}
 .pfiche h2{font-size:15px;text-transform:uppercase;letter-spacing:.5px;text-align:center;border-bottom:1px solid #101c2b;padding-bottom:6px;margin:12px 0}
 .pid{display:flex;gap:14px;align-items:flex-start;margin-bottom:10px}
 .pname{font-size:18px;font-weight:800}.pid>div:first-child{flex:1;font-size:12px;line-height:1.6}
 .pphoto{width:104px;height:132px;border:2px solid #101c2b;display:flex;align-items:center;justify-content:center;overflow:hidden;color:#888;font-weight:700;font-size:11px}
 .pphoto img{width:100%;height:100%;object-fit:cover}
 table.pt{width:100%;border-collapse:collapse;font-size:12px}
 table.pt td{border:1px solid #b8bec7;padding:5px 9px}
 table.pt td.l{width:34%;background:#eef1f5;font-weight:700;font-size:10.5px;text-transform:uppercase}
 .pflag{margin-top:8px;border:2px solid #b3261e;color:#b3261e;font-weight:800;font-size:11px;padding:7px 10px;text-transform:uppercase}
 .psign{display:flex;justify-content:space-between;margin-top:40px;font-size:12px}
 .psign div{width:42%;border-top:1px solid #15202e;padding-top:5px;text-align:center}
 .pfoot{display:flex;justify-content:space-between;font-size:9.5px;color:#6b7686;margin-top:16px}
}`; document.head.appendChild(st);
  const pa=document.createElement("div"); pa.id="printArea"; document.body.appendChild(pa);
})();
/* ============ Manifest PWA (généré en mémoire) ============ */
(function(){ try{
  const mani={name:"SIGCH — Contrôle National Hôtelier",short_name:"SIGCH",start_url:"/",display:"standalone",background_color:"#15639c",theme_color:"#15639c",
    icons:[{src:"/icon-192.png",sizes:"192x192",type:"image/png"},{src:"/icon-512.png",sizes:"512x512",type:"image/png"}]};
  const blob=new Blob([JSON.stringify(mani)],{type:"application/manifest+json"});
  const l=document.querySelector('link[rel=manifest]'); if(l) l.href=URL.createObjectURL(blob);
}catch(e){} })();
/* ============ Mode hors ligne : Service Worker + écoute connexion ============ */
(function(){
  // Enregistre le service worker (met l'app + le moteur OCR en cache pour un usage hors ligne sur déploiement).
  // Dans l'aperçu hébergé (bac à sable), l'enregistrement peut être bloqué : échec silencieux, l'app reste pleinement utilisable (localStorage).
  if("serviceWorker" in navigator){ try{ navigator.serviceWorker.register("/sw.js").catch(()=>{}); }catch(e){} }
  // Met à jour l'indicateur en ligne / hors ligne et signale le changement d'état.
  function onNet(){ try{ updateNet(); }catch(e){} try{ if(navigator.onLine){ toast("Connexion rétablie","ok"); if(typeof startAutoSync==="function"&&DB.autosync) startAutoSync(); } else { toast("Hors ligne — l'application reste utilisable (données locales)","warn"); } }catch(e){} }
  window.addEventListener("online",onNet);
  window.addEventListener("offline",onNet);
})();
/* ============ Raccordement automatique des établissements officiels (rapport périodique) ============ */
(function(){ try{
  if(!Array.isArray(DB.hotels)) return;
  const seen=new Set(DB.hotels.map(h=>hnorm(h.nom))); let added=0;
  REPORT_HOTELS.forEach(([nom,pref,ville])=>{ const key=hnorm(nom); if(!key||seen.has(key)) return; seen.add(key);
    DB.hotels.push({id:uid("H"),nom,prefecture:PREFECTURES[pref]?pref:"Bangui",ville:ville||pref||"Bangui",quartier:"",tel:"",chambres:20,etoiles:3,tarifBase:30000,actif:true}); added++; });
  if(added){ persist(); logAudit("REFERENTIEL","Raccordement automatique de "+added+" établissement(s) du rapport officiel"); }
}catch(e){} })();
/* (désactivé) complément auto de démo — la base serveur fait foi */
/* ============ Initialisation ============ */
window.__sigchStart = async function __sigchStart(){
  if(window.__sigchStarted) return;
  window.__sigchStarted = true;
  applyCfg();
  await bootCentral();
  if(SESS && DB.users.some(u=>u.id===SESS.id)){ CURRENT=can("dash")?"dash":(NAV.flatMap(g=>g.items).find(i=>i.roles.includes(SESS.role))||{id:"settings"}).id; renderApp(); startIdle(); startAutoSync(); }
  else { SESS=null; renderLogin(); }
};
if(document.getElementById("login")){ window.__sigchStart(); }
else {
  // shell pas encore injecté (course avec React) : attendre un tick
  const wait=()=>{ if(document.getElementById("login")) window.__sigchStart(); else setTimeout(wait,20); };
  wait();
}
