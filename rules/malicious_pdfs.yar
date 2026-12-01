rule BSCL_PDF_AutoExec_Javascript {
    meta:
        author = "BSCL Security"
        description = "Detects PDF files combining automatic open actions with embedded JavaScript or Launch"
        severity = "high"
    strings:
        $pdf_hdr = "%PDF-"
        $open = /\/OpenAction[\s\[<0-9]/
        $aa = /\/AA[\s\[<0-9]/
        $js1 = /\/JavaScript[\s\/<\(]/
        $js2 = /\/JS[\s\/<\(\[]/
        $launch = /\/Launch[\s\/<]/
    condition:
        $pdf_hdr at 0 and ((($open or $aa) and ($js1 or $js2)) or $launch)
}
