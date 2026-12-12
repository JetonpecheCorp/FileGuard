namespace FileGuard.Abstractions;

/// <summary>
/// Formats de document pris en charge pour la validation.
/// </summary>
[Flags]
public enum DocumentFormat
{
    /// <summary>Aucun format de document autorisé.</summary>
    None = 0,
    /// <summary>Format PDF (Portable Document Format).</summary>
    Pdf = 1 << 0,
    /// <summary>Format Microsoft Word OpenXML (.docx).</summary>
    Docx = 1 << 1,
    /// <summary>Format Microsoft Excel OpenXML (.xlsx).</summary>
    Xlsx = 1 << 2,
    /// <summary>Format Microsoft PowerPoint OpenXML (.pptx).</summary>
    Pptx = 1 << 3,
    /// <summary>Format CSV (Comma-Separated Values).</summary>
    Csv = 1 << 4,
    /// <summary>Format texte brut (.txt).</summary>
    Txt = 1 << 5,
    /// <summary>Format JSON (JavaScript Object Notation).</summary>
    Json = 1 << 6,
    /// <summary>Format XML (Extensible Markup Language).</summary>
    Xml = 1 << 7,
    /// <summary>Format RTF (Rich Text Format).</summary>
    Rtf = 1 << 8,
    /// <summary>Format OpenDocument Texte (.odt).</summary>
    Odt = 1 << 9,
    /// <summary>Format OpenDocument Classeur (.ods).</summary>
    Ods = 1 << 10,
    /// <summary>Format OpenDocument Présentation (.odp).</summary>
    Odp = 1 << 11,

    /// <summary>Tous les formats de document pris en charge.</summary>
    All = Pdf | Docx | Xlsx | Pptx | Csv | Txt | Json | Xml | Rtf | Odt | Ods | Odp
}
