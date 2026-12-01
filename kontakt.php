<?php
/**
 * Kontaktformular Brunneneck – versendet Anfragen per E-Mail.
 * Läuft auf dem IONOS-Webspace (PHP mail()).
 */

$empfaenger = 'kontakt@tiedemann-gruppe.de';
$absender   = 'website@brunneneckberlin.de';   // Absenderadresse der Website
$danke      = 'danke.html';
$en         = (($_POST['sprache'] ?? '') === 'en');
$danke      = $en ? 'danke.html?lang=en' : 'danke.html';
$fehler     = $en ? 'danke.html?fehler=1&lang=en' : 'danke.html?fehler=1';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: index.html');
    exit;
}

require __DIR__ . '/_formschutz.php';

function feld($name, $max = 2000) {
    $wert = isset($_POST[$name]) ? trim((string) $_POST[$name]) : '';
    $wert = str_replace(["\r\n", "\r"], "\n", $wert);
    return mb_substr($wert, 0, $max);
}
function zeile($wert) {
    // keine Zeilenumbrüche in Kopfzeilen
    return trim(preg_replace('/[\r\n]+/', ' ', $wert));
}

$name      = zeile(feld('name', 200));
$telefon   = zeile(feld('telefon', 100));
$email     = zeile(feld('email', 200));
$interesse = zeile(feld('interesse', 200));
$nachricht = feld('nachricht', 5000);
$seite     = zeile(feld('seite', 200));

// Spam-Schutz: Verdächtiges wird nicht verschickt, der Absender sieht trotzdem die Danke-Seite
$grund = spam_grund('kontakt', ['name' => $name, 'email' => $email, 'telefon' => $telefon, 'nachricht' => $nachricht]);
if ($grund !== null) {
    spam_protokoll('kontakt', $grund);
    header('Location: ' . $danke);
    exit;
}

$rueckruf  = !empty($_POST['rueckruf']);
$email_ok  = filter_var($email, FILTER_VALIDATE_EMAIL) !== false;
$tel_ok    = preg_match_all('/\d/', $telefon) >= 6;
// Rückruf-Formular (mobil): Telefon genügt, E-Mail freiwillig
if ($name === '' || empty($_POST['datenschutz']) || ($rueckruf ? !$tel_ok : !$email_ok)) {
    header('Location: ' . $fehler);
    exit;
}

$betreff = ($rueckruf ? 'Rückruf-Bitte Brunneneck' : 'Anfrage Brunneneck') . ($interesse !== '' ? ' – ' . $interesse : '');
$text  = $rueckruf ? "Bitte um Rückruf über brunneneckberlin.de (Kurzformular auf dem Handy)\n\n" : "Neue Anfrage über brunneneckberlin.de\n\n";
$text .= "Name:       $name\n";
$text .= "E-Mail:     " . ($email !== '' ? $email : '–') . "\n";
$text .= "Telefon:    " . ($telefon !== '' ? $telefon : '–') . "\n";
$text .= "Interesse:  " . ($interesse !== '' ? $interesse : '–') . "\n";
$text .= "Seite:      " . ($seite !== '' ? $seite : '–') . ($en ? ' (englische Seite – bitte auf Englisch antworten)' : '') . "\n\n";
$text .= "Gefunden über (Angabe):   " . quelle_text() . "\n";
$text .= "Kanal (automatisch):      " . kanal_text() . "\n\n";
$text .= "Nachricht:\n" . ($nachricht !== '' ? $nachricht : '–') . "\n\n";
$text .= "Datenschutzerklärung akzeptiert: ja\n";
$text .= "Gesendet: " . date('d.m.Y H:i') . "\n";

$kopf  = "From: Brunneneck Website <$absender>\r\n";
if ($email_ok) {
    $kopf .= "Reply-To: " . (preg_match('/^[^<>]+$/', $name) ? "$name <$email>" : $email) . "\r\n";
}
$kopf .= "MIME-Version: 1.0\r\n";
$kopf .= "Content-Type: text/plain; charset=UTF-8\r\n";
$kopf .= "Content-Transfer-Encoding: 8bit\r\n";

$ok = mail($empfaenger, '=?UTF-8?B?' . base64_encode($betreff) . '?=', $text, $kopf, '-f' . $absender);

header('Location: ' . ($ok ? $danke : $fehler));
exit;
