namespace FileGuard.Abstractions;

[Flags]
public enum DocumentFormat
{
    None = 0,
    Pdf = 1 << 0,
    Docx = 1 << 1,
    Xlsx = 1 << 2,
    Pptx = 1 << 3,
    Csv = 1 << 4,
    Txt = 1 << 5,
    Json = 1 << 6,
    Xml = 1 << 7,

    All = Pdf | Docx | Xlsx | Pptx | Csv | Txt | Json | Xml
}
