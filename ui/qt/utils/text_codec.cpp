/* text_codec.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "text_codec.h"

#include <cerrno>

#include <glib.h>

static const GIConv invalid_iconv = reinterpret_cast<GIConv>(-1);

QStringList text_codec_names()
{
    /* iconv has no portable way to enumerate its character sets, so probe
     * a fixed list. It is ordered as it is shown to the user. */
    static const char *const candidates[] = {
        "Big5", "Big5-HKSCS", "CP949", "EUC-JP", "EUC-KR", "GB18030", "GBK",
        "IBM437", "IBM850", "IBM852", "IBM855", "IBM857", "IBM860", "IBM861",
        "IBM862", "IBM863", "IBM864", "IBM865", "IBM866", "IBM869", "CP874",
        "ISO-2022-JP",
        "ISO-8859-1", "ISO-8859-2", "ISO-8859-3", "ISO-8859-4",
        "ISO-8859-5", "ISO-8859-6", "ISO-8859-7", "ISO-8859-8",
        "ISO-8859-9", "ISO-8859-10", "ISO-8859-11", "ISO-8859-13",
        "ISO-8859-14", "ISO-8859-15", "ISO-8859-16",
        "KOI8-R", "KOI8-U", "MACINTOSH", "SHIFT_JIS", "TIS-620",
        "UTF-16", "UTF-16BE", "UTF-16LE", "UTF-32", "UTF-32BE", "UTF-32LE",
        "WINDOWS-1250", "WINDOWS-1251", "WINDOWS-1252", "WINDOWS-1253",
        "WINDOWS-1254", "WINDOWS-1255", "WINDOWS-1256", "WINDOWS-1257",
        "WINDOWS-1258"
    };
    static QStringList names;

    if (names.isEmpty()) {
        for (const char *name : candidates) {
            GIConv cd = g_iconv_open("UTF-8", name);
            if (cd != invalid_iconv) {
                names << QString::fromLatin1(name);
                g_iconv_close(cd);
            }
        }
    }

    return names;
}

QString text_codec_decode(const QByteArray &bytes, const QString &name)
{
    GIConv cd = g_iconv_open("UTF-8", name.toLatin1().constData());
    if (cd == invalid_iconv) {
        return QString::fromUtf8(bytes.constData(), static_cast<int>(bytes.size()));
    }

    /* Size of a code unit, so that skipping bad input keeps the alignment. */
    gsize unit = name.startsWith("UTF-32") ? 4 : name.startsWith("UTF-16") ? 2 : 1;

    QByteArray utf8;
    char buf[4096];
    gchar *in = const_cast<gchar *>(bytes.constData());
    gsize in_left = static_cast<gsize>(bytes.size());

    while (in_left > 0) {
        gchar *out = buf;
        gsize out_left = sizeof(buf);
        gsize ret = g_iconv(cd, &in, &in_left, &out, &out_left);
        int err = errno;

        utf8.append(buf, static_cast<int>(out - buf));
        if (ret != static_cast<gsize>(-1)) {
            break;
        }
        if (err == E2BIG) {
            continue;
        }

        utf8.append("\xEF\xBF\xBD"); /* U+FFFD REPLACEMENT CHARACTER */
        if (err != EILSEQ || in_left <= unit) {
            break; /* truncated or unrecoverable input */
        }
        in += unit;
        in_left -= unit;
    }

    /* Some decoders (e.g. WINDOWS-1258) hold back a character. */
    gchar *out = buf;
    gsize out_left = sizeof(buf);
    g_iconv(cd, nullptr, nullptr, &out, &out_left);
    utf8.append(buf, static_cast<int>(out - buf));
    g_iconv_close(cd);

    return QString::fromUtf8(utf8.constData(), static_cast<int>(utf8.size()));
}
