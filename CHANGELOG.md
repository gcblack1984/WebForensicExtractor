# Novità delle versioni

## 4.3.1
- Copia di consultazione con video e audio insieme: alla chiusura, se l'audio è stato registrato,
  il programma crea `video/sessione_con_audio.mkv`. Le tracce sono copiate senza ricodifica dai
  file originali, che restano nel pacchetto con le loro impronte; lo scostamento tra audio e video
  viene misurato e riportato nel registro, nel manifest e nel verbale.
- L'unione è scritta nel programma stesso: nessun componente esterno aggiunto (niente FFmpeg),
  quindi nessuna licenza di terze parti in più.

## 4.3.0
- Marca temporale qualificata facoltativa: con il pulsante *Marca temporale…* si indicano
  certificatore, indirizzo del servizio e credenziali (password cifrata con le credenziali di
  Windows). FreeTSA resta il servizio predefinito e quello di riserva se il certificatore non
  risponde. Nel registro e nel verbale sono indicati tipo di marca e firmatario.
- Registrazione dell'audio riprodotto dal computer durante l'acquisizione, in un file WAV
  separato allineato al video (opzione *Registra audio*; il microfono non viene usato).
- Origine dei contenuti: per ogni pagina caricata vengono registrati l'indirizzo IP del server e
  il certificato TLS presentato al browser; alla chiusura il programma verifica a parte DNS e
  certificati dei siti e salva i certificati nella cartella `rete`.
- Verifica dell'ambiente prima della navigazione: file hosts e impostazioni proxy della
  postazione, riportati nel manifest e nel verbale.
- Prova funzionale automatica su Windows prima di ogni compilazione.

## 4.2.0
- Pubblicata sul Microsoft Store: https://apps.microsoft.com/detail/9P840HL08JPT
- Verbale generico, utilizzabile da qualsiasi operatore anche civile: nessuna intestazione, stemma
  o nome predefinito; operatori nel formato *Nome e cognome | Qualifica | Ente*; tipi di atto di
  polizia giudiziaria disponibili come opzione.
- Corretto un errore che impediva l'apertura della finestra del verbale.
- Compilazione possibile anche senza l'icona della versione portabile e senza l'emblema.

## 4.1.1
- Schermata di avvio generica anche per la versione portabile; autore indicato come Giovanni Ciccarese.

## 4.1.0
- Preparazione per il Microsoft Store: pacchetto MSIX; dati nel profilo utente e acquisizioni in
  Documenti quando il programma è installato dallo Store; grafica originale senza emblemi; tipo di
  distribuzione registrato nel manifest e nel verbale.

## 4.0.4 - 4.0.7
- Distribuzione open source con licenza EUPL 1.2.
- Finestra principale e browser a tutto schermo; tema chiaro predefinito.
- Menu con il tasto destro (Taglia, Copia, Incolla, Seleziona tutto) in tutti i campi.
- Schermata di avvio immediata con barra di caricamento.

## 4.0 - 4.0.3
- Nuova interfaccia grafica: temi chiaro e scuro, fascia di stato, contatore e cronometro,
  registro colorato, suggerimenti.
- Verbale come procedura guidata; pulsanti dell'archivio sempre visibili.

## 3.0 - 3.7
- Modalità pagina pubblica e con login, scelta della piattaforma, espansione dei commenti.
- Verbale delle operazioni in Word, archivio delle acquisizioni, nuova acquisizione con
  archiviazione o scarto, stemma nel verbale.

## 1.0 - 2.0
- Prima versione: acquisizione con browser automatizzato, impronte, pacchetto ZIP e marca temporale.
- Interfaccia grafica ed eseguibile per Windows.
