# Opens each graduation DOCX in Microsoft Word, updates the TOC / list of figures / list of tables and the page fields,
# saves the DOCX and exports a PDF (to -PdfDir, default: next to the DOCX) for a visual layout check.
#   powershell -ExecutionPolicy Bypass -File docs/final_submission/tools/update_fields.ps1 [-PdfDir <folder>]
param([string]$PdfDir = "")
$ErrorActionPreference = "Stop"
$base = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not $PdfDir) { $PdfDir = $base }
function Log($m) { "{0:HH:mm:ss} {1}" -f (Get-Date), $m }
$names = @("Bao_Cao_Tong_Quan_He_Thong_SOC_AIsoar_HybridRAG", "Kich_Ban_Bao_Ve_Do_An",
           "Bo_Cau_Hoi_Phan_Bien_Va_Tra_Loi", "Huong_Dan_Cai_Dat_Va_Van_Hanh")
$word = New-Object -ComObject Word.Application
$word.Visible = $false
$word.DisplayAlerts = 0
$word.Options.CheckSpellingAsYouType = $false
$word.Options.CheckGrammarAsYouType = $false
try {
    foreach ($n in $names) {
        $docx = Join-Path $base "$n.docx"
        $pdf = Join-Path $PdfDir "$n.pdf"
        Log "open $n"
        $doc = $word.Documents.Open($docx, $false, $false, $false)
        $doc.SpellingChecked = $true
        $doc.GrammarChecked = $true
        foreach ($t in $doc.TablesOfContents) { $t.Update() | Out-Null }
        $doc.Repaginate()
        foreach ($t in $doc.TablesOfContents) { $t.UpdatePageNumbers() | Out-Null }
        foreach ($s in $doc.Sections) { foreach ($f in $s.Footers) { $f.Range.Fields.Update() | Out-Null } }
        $doc.Save()
        $doc.SaveAs2([string]$pdf, 17)
        $pages = $doc.ComputeStatistics(2)
        $tocs = $doc.TablesOfContents.Count
        Log "done $n pages=$pages tocs=$tocs"
        $doc.Close(0)
    }
} finally {
    $word.Quit()
}
