<?php
/**
 * Gemeinsamer Spam-Schutz und Herkunfts-Erkennung für kontakt.php und interessent.php.
 * Wird nur eingebunden, nicht direkt aufgerufen.
 *
 * Spam-Prüfung (spam_grund):
 *  - verstecktes Feld "website" muss leer sein (Honeypot)
 *  - Feld "fs_js" wird per JavaScript auf der Seite gesetzt (Bots schicken Formulare meist ohne Browser)
 *  - "fs_t" = Sekunden zwischen Seitenaufruf und Absenden, mindestens 4
 *  - keine kyrillische/chinesische/arabische Schrift, höchstens 1 Link, keine typischen Spam-Wörter
 *  - höchstens 3 Absendungen pro Stunde und Anschluss (nur gehashte IP, wird nach 1 Stunde verworfen)
 *
 * Erkannter Spam wird nicht verschickt; in _daten/spam.log steht nur Datum, Formular und Grund.
 */

if (realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === realpath(__FILE__)) {
    http_response_code(404);
    exit;
}

function fs_daten_ordner() {
    $dir = __DIR__ . '/_daten';
    if (!is_dir($dir)) { @mkdir($dir, 0750, true); }
    if (!file_exists($dir . '/.htaccess')) {
        @file_put_contents($dir . '/.htaccess', "Require all denied\n<IfModule !mod_authz_core.c>\n  Deny from all\n</IfModule>\n");
    }
    return $dir;
}

function fs_rate_limit($formular, $max = 3, $fenster = 3600) {
    $dir  = fs_daten_ordner();
    $salz = $dir . '/salz.txt';
    if (!is_file($salz)) { @file_put_contents($salz, bin2hex(random_bytes(16))); }
    $schluessel = hash('sha256', ($_SERVER['REMOTE_ADDR'] ?? '') . '|' . @file_get_contents($salz) . '|' . date('Y-m-d'));
    $datei = $dir . '/limit-' . preg_replace('/[^a-z]/', '', $formular) . '.json';
    $fh = @fopen($datei, 'c+');
    if (!$fh) return false;
    flock($fh, LOCK_EX);
    $daten = json_decode(stream_get_contents($fh), true) ?: [];
    $jetzt = time();
    foreach ($daten as $k => $zeiten) {   // alte Einträge verwerfen
        $daten[$k] = array_values(array_filter($zeiten, function ($t) use ($jetzt, $fenster) { return $t > $jetzt - $fenster; }));
        if (!$daten[$k]) unset($daten[$k]);
    }
    $zu_viel = count($daten[$schluessel] ?? []) >= $max;
    if (!$zu_viel) $daten[$schluessel][] = $jetzt;
    ftruncate($fh, 0); rewind($fh);
    fwrite($fh, json_encode($daten));
    flock($fh, LOCK_UN); fclose($fh);
    return $zu_viel;
}

/** Gibt den Grund zurück, wenn es nach Spam aussieht, sonst null. */
function spam_grund($formular, array $felder) {
    if (!empty($_POST['website'])) return 'honeypot';
    if (($_POST['fs_js'] ?? '') !== 'b3') return 'ohne-browser';
    if ((int) ($_POST['fs_t'] ?? 0) < 4) return 'zu-schnell';

    $alles = implode("\n", $felder);
    if (preg_match('/[\x{0400}-\x{04FF}\x{0600}-\x{06FF}\x{0E00}-\x{0E7F}\x{3040}-\x{30FF}\x{4E00}-\x{9FFF}\x{AC00}-\x{D7AF}]/u', $alles)) return 'fremde-schrift';
    if (preg_match_all('~(https?://|www\.)~i', $alles) >= 2) return 'links';
    if (preg_match('~(https?://|www\.|\.ru\b|\.cn\b)~i', $felder['name'] ?? '')) return 'link-im-namen';
    if (preg_match('/\b(viagra|cialis|casino|crypto|bitcoin|forex|seo (service|agency|expert)|backlinks?|guest post|loan offer|porn|escort|ranking on google|web design services?)\b/i', $alles)) return 'spam-woerter';
    if (fs_rate_limit($formular)) return 'zu-oft';
    return null;
}

function spam_protokoll($formular, $grund) {
    $dir = fs_daten_ordner();
    @file_put_contents($dir . '/spam.log', date('Y-m-d H:i') . ";$formular;$grund\n", FILE_APPEND);
}

/** Lesbare Herkunft aus den per JavaScript übermittelten Angaben (URL-Parameter, verweisende Seite). */
function kanal_text() {
    $roh = substr(preg_replace('/[\x00-\x1F\x7F]/', '', (string) ($_POST['fs_kanal'] ?? '')), 0, 300);
    if ($roh === '' || $roh === 'direkt') return 'direkt aufgerufen oder intern weitergeklickt';
    $w = [];
    foreach (explode('|', $roh) as $teil) {
        $p = explode('=', $teil, 2);
        if (count($p) === 2) $w[$p[0]] = trim($p[1]);
    }
    $quelle = strtolower($w['utm_source'] ?? '');
    $medium = strtolower($w['utm_medium'] ?? '');
    $kamp   = $w['utm_campaign'] ?? ($w['mtm_campaign'] ?? '');
    $term   = $w['utm_term'] ?? '';
    $ref    = strtolower($w['ref'] ?? '');

    if ($quelle === 'google' && in_array($medium, ['cpc', 'ppc', 'paid'])) {
        $t = 'Google-Anzeige';
        if ($term !== '') $t .= ' (Suchbegriff/Keyword: ' . $term . ')';
        return $t;
    }
    if ($medium === 'email' || $quelle === 'newsletter' || strpos($quelle, 'brevo') !== false || stripos($kamp, 'we30') !== false || strpos($ref, 'sendib') !== false) {
        return 'Newsletter' . ($kamp !== '' ? ' (' . $kamp . ')' : '');
    }
    if ($quelle !== '') {
        return 'Kampagnen-Link: ' . $quelle . ($medium !== '' ? ' / ' . $medium : '') . ($kamp !== '' ? ' / ' . $kamp : '');
    }
    $karte = [
        'google.' => 'Google-Suche (ohne Anzeige)', 'bing.' => 'Bing-Suche', 'duckduckgo.' => 'DuckDuckGo-Suche', 'ecosia.' => 'Ecosia-Suche',
        'instagram.' => 'Instagram', 'facebook.' => 'Facebook', 'linkedin.' => 'LinkedIn',
        'tiedemann-gruppe.de' => 'Website Tiedemann Gruppe', 'immobilienscout24.' => 'ImmoScout24', 'immowelt.' => 'Immowelt',
        'engelvoelkers.' => 'Engel & Völkers', 'chatgpt.' => 'ChatGPT', 'perplexity.' => 'Perplexity',
    ];
    foreach ($karte as $teil => $name) {
        if ($ref !== '' && strpos($ref, $teil) !== false) return $name;
    }
    return $ref !== '' ? 'verweisende Website: ' . $ref : 'unbekannt';
}

function quelle_text() {
    $q = trim(preg_replace('/[\r\n]+/', ' ', (string) ($_POST['quelle'] ?? '')));
    return $q !== '' ? mb_substr($q, 0, 100) : 'keine Angabe';
}
