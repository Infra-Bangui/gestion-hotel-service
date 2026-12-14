# SIGCH Android (APK)

Enveloppe Capacitor : l'APK ouvre le serveur SIGCH dans une WebView. Au premier
lancement, l'utilisateur saisit l'adresse du serveur (prod
`https://gestion-hotel.datapr.org`, ou LAN `http://192.168.10.183:8080`),
mémorisée ensuite. Si le serveur est injoignable, l'écran de saisie revient.

Les mises à jour de l'interface n'exigent **pas** de nouvel APK : elles viennent du serveur.

## Compiler

Prérequis : JDK 21 et Android SDK (`ANDROID_HOME`).

```bash
cd mobile && npm install
export JAVA_HOME=/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home
echo "sdk.dir=$HOME/Library/Android/sdk" > android/local.properties
npm run apk   # -> android/app/build/outputs/apk/debug/app-debug.apk
```

APK debug (signé avec la clé de debug) : installable directement (sources inconnues).
Pour le Play Store, il faudra un keystore de release et `./gradlew bundleRelease`.
