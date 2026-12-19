# Pubblicazioni su OpenStore

## Versione 0.3.1 del 19 dicembre 2026

[OpenStore](https://open-store.io/app/utcieid.milattanzio/) mostra **0.3.1**
come versione corrente per ARM64. Sono stati verificati il changelog, la nuova
descrizione e l'ordine delle cinque schermate pubbliche da 1224 × 2595 pixel.
La scheda dichiara l'uso di IA per la generazione di codice. Le schermate
provengono dall'interfaccia AXAML con soli dati dimostrativi.

Il pacchetto `utcieid.milattanzio_0.3.1_arm64.click` per Ubuntu Touch 24.04-2.x
è di 46.685.168 byte e ha impronta SHA-256
`ba07a53b333e23e7bc351083470eef96f79cf7f7fb90423e7cd8b1f31e1c71fe`.
Il profilo mantiene i permessi per rete, NFC e fotocamera.

La [correzione della issue #1](https://github.com/MiLattanzio/UTCIEID/issues/1)
permette di regolare il testo dal 90% al 150%. Sono passati 212 test automatici
e il controllo delle quattro schede a 320 × 480. Su Miragem è stata provata la
build amd64 con il profilo Pixel 3a, verificando la posizione del messaggio NFC,
il ripristino al 100% e la preferenza dopo la riapertura. Le prove con CIE reale
sul Fairphone 5 si riferiscono alla versione precedente.

## Versione 0.3.0 del 28 novembre 2026

**UTCIEID 0.3.0 è stata pubblicata su
[OpenStore](https://open-store.io/app/utcieid.milattanzio/).** La pagina pubblica,
la versione corrente e le cinque schermate dimostrative sono state verificate
il 28 novembre 2026. Il pacchetto ha superato i controlli automatici dello store.

### Pacchetto verificato

- `utcieid.milattanzio_0.3.0_arm64.click`, 46.682.292 byte.
- SHA-256: `22bccbbf279766ed17c3285f6996592892a93856a0ea9f5be6047cd6868e8aba`.
- Ubuntu Touch `24.04-2.x`, architettura ARM64.
- Maintainer: `Mi Lattanzio <mi@polecola.it>`.
- Profilo standard: `networking`, `nfc`, `camera`; nessun permesso del portachiavi.
- 203 test automatici superati; nove test mirati rieseguiti dopo la correzione
  del messaggio di blocco dell'archivio, tutti superati.
- Installazione su Fairphone 5 con AppArmor `enforce`; prova sintetica dell'archivio
  riuscita e accesso a Secret Service respinto dal profilo standard.
- Trasferimento verificato della carta precedente; l'utente ha confermato dati,
  foto e certificato, lettura usando il PIN salvato e lettura con PIN manuale.

Le cinque schermate provengono dall'interfaccia AXAML reale con fixture sintetiche.
Mostrano CIE, QR, dati dimostrativi, certificato e archivio cifrato. Nessun dato della
CIE usata nelle prove è incluso. Generatore, immagini e hash sono in
[`packaging/openstore/screenshots`](https://github.com/MiLattanzio/UTCIEID/tree/75b830b13464013efb10d6df320c00fda95d19db/packaging/openstore/screenshots).

## Superamento della soluzione Secret Service

La bozza 0.2.0 usava il portachiavi di sistema nel dispositivo di sviluppo, tramite
un'estensione del profilo AppArmor autorizzata localmente. Il Click standard non
installava quel permesso. La richiesta di revisione è stata inviata il 26 novembre
2026 nel gruppo Telegram ufficiale OpenStore; la discussione ha evidenziato
l'assenza di isolamento dei segreti per applicazione.

La 0.3.0 sostituisce quel backend con un archivio locale cifrato a passphrase,
mantenendo il PIN manuale. Il vecchio backend è escluso dalle build ordinarie.
Non vengono richieste modifiche manuali di AppArmor agli utenti. Il trasferimento
della registrazione di sviluppo è stato effettuato con una build temporanea,
mai caricata sullo store, verificando la copia prima di rimuovere i vecchi segreti.

Non si presenta la discussione Telegram come approvazione formale dei revisori:
il risultato osservato per la 0.3.0 è il superamento dei controlli automatici sul
pacchetto confinato. La [privacy](privacy.md), il [formato dell'archivio](vault.md)
e le [verifiche](verification.md) descrivono comportamento e limiti della versione.
