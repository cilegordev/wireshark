/* text_codec.h
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef TEXT_CODEC_H
#define TEXT_CODEC_H

#include <QByteArray>
#include <QString>
#include <QStringList>

/* Character set conversion using GLib's iconv wrapper. */

/* Names of the character sets supported by the iconv implementation,
 * excluding US-ASCII and UTF-8, which the dialogs list themselves. */
QStringList text_codec_names();

/* Decode bytes in the named character set. Invalid input is replaced
 * with U+FFFD. */
QString text_codec_decode(const QByteArray &bytes, const QString &name);

#endif /* TEXT_CODEC_H */
