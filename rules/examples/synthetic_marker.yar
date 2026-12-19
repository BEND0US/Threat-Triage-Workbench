rule Synthetic_Triage_Marker : demo
{
    meta:
        description = "Finds the marker in this project's harmless sample files"
        author = "Threat Triage Workbench"
    strings:
        $marker = "TTW-SYNTHETIC-SAMPLE" ascii wide
    condition:
        $marker
}
