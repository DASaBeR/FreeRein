import React, {useMemo, useState} from 'react';
import {Linking, ScrollView, StyleSheet, Text, TouchableOpacity, View} from 'react-native';
import {
  FREEREIN_COLORS as C,
  FREEREIN_RADIUS as R,
  parseMarkdownBlocks,
  type AlertKind,
  type MarkdownBlock,
  type MarkdownInline,
} from '@freerein/connectivity';
import {copyTextToClipboard} from '../nativeBridges';

interface MarkdownViewProps {
  markdown: string;
  compact?: boolean;
}

export function MarkdownView({markdown, compact = false}: MarkdownViewProps) {
  const blocks = useMemo(() => parseMarkdownBlocks(markdown), [markdown]);

  if (blocks.length === 0) {
    return null;
  }

  return (
    <View style={[styles.container, compact && styles.containerCompact]}>
      {blocks.map((block, idx) => (
        <MarkdownBlockNode key={idx} block={block} compact={compact} />
      ))}
    </View>
  );
}

function MarkdownBlockNode({block, compact}: {block: MarkdownBlock; compact: boolean}) {
  switch (block.type) {
    case 'heading': {
      const headingStyle =
        block.level === 1
          ? styles.h1
          : block.level === 2
            ? styles.h2
            : block.level === 3
              ? styles.h3
              : styles.h4;
      return (
        <Text style={[headingStyle, compact && styles.headingCompact]} selectable>
          {renderInlines(block.inlines)}
        </Text>
      );
    }

    case 'paragraph':
      return (
        <Text style={[styles.paragraph, compact && styles.paragraphCompact]} selectable>
          {renderInlines(block.inlines)}
        </Text>
      );

    case 'code_block':
      return <CodeBlockCard language={block.language} code={block.code} />;

    case 'list':
      return (
        <View style={styles.list}>
          {block.items.map((item, i) => (
            <View key={i} style={[styles.listRow, {paddingLeft: item.indent * 14}]}>
              <Text style={styles.listMarker}>{item.marker}</Text>
              <Text style={[styles.listText, compact && styles.paragraphCompact]} selectable>
                {renderInlines(item.inlines)}
              </Text>
            </View>
          ))}
        </View>
      );

    case 'blockquote': {
      const palette = alertPalette(block.alertKind);
      return (
        <View style={[styles.quoteBox, {borderLeftColor: palette.accent, backgroundColor: palette.bg}]}>
          {block.alertKind ? (
            <Text style={[styles.alertLabel, {color: palette.accent}]}>{block.alertKind}</Text>
          ) : null}
          <Text style={[styles.quoteText, compact && styles.paragraphCompact]} selectable>
            {renderInlines(block.inlines)}
          </Text>
        </View>
      );
    }

    case 'table':
      return (
        <ScrollView horizontal showsHorizontalScrollIndicator style={styles.tableScroll}>
          <View style={styles.table}>
            <View style={[styles.tableRow, styles.tableHeaderRow]}>
              {block.headers.map((cell, ci) => (
                <View key={ci} style={styles.tableCell}>
                  <Text style={styles.tableHeaderText} selectable>
                    {renderInlines(cell)}
                  </Text>
                </View>
              ))}
            </View>
            {block.rows.map((row, ri) => (
              <View key={ri} style={[styles.tableRow, ri % 2 === 1 && styles.tableRowAlt]}>
                {block.headers.map((_, ci) => (
                  <View key={ci} style={styles.tableCell}>
                    <Text style={styles.tableCellText} selectable>
                      {renderInlines(row[ci] ?? [])}
                    </Text>
                  </View>
                ))}
              </View>
            ))}
          </View>
        </ScrollView>
      );

    case 'hr':
      return <View style={styles.hr} />;
  }
}

function CodeBlockCard({language, code}: {language: string; code: string}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    copyTextToClipboard(code);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <View style={styles.codeCard}>
      <View style={styles.codeHeader}>
        <Text style={styles.codeLang}>{language || 'code'}</Text>
        <TouchableOpacity style={styles.copyBtn} onPress={handleCopy} accessibilityRole="button">
          <Text style={styles.copyBtnText}>{copied ? '✓ Copied' : 'Copy'}</Text>
        </TouchableOpacity>
      </View>
      <ScrollView horizontal showsHorizontalScrollIndicator contentContainerStyle={styles.codeScrollContent}>
        <Text style={styles.codeText} selectable>
          {code}
        </Text>
      </ScrollView>
    </View>
  );
}

function renderInlines(inlines: readonly MarkdownInline[]): React.ReactNode {
  return inlines.map((node, idx) => {
    switch (node.type) {
      case 'text':
        return <React.Fragment key={idx}>{node.text}</React.Fragment>;
      case 'code':
        return (
          <Text key={idx} style={styles.inlineCode}>
            {' '}
            {node.text}{' '}
          </Text>
        );
      case 'bold':
        return (
          <Text key={idx} style={styles.bold}>
            {renderInlines(node.children)}
          </Text>
        );
      case 'italic':
        return (
          <Text key={idx} style={styles.italic}>
            {renderInlines(node.children)}
          </Text>
        );
      case 'strike':
        return (
          <Text key={idx} style={styles.strike}>
            {renderInlines(node.children)}
          </Text>
        );
      case 'link': {
        const isWeb = /^https?:\/\//i.test(node.url);
        if (isWeb) {
          return (
            <Text
              key={idx}
              style={styles.link}
              onPress={() => {
                void Linking.openURL(node.url).catch(() => {});
              }}>
              {node.label}
            </Text>
          );
        }
        return (
          <Text key={idx} style={styles.fileChip}>
            {node.label}
          </Text>
        );
      }
    }
  });
}

function alertPalette(kind?: AlertKind): {accent: string; bg: string} {
  switch (kind) {
    case 'TIP':
      return {accent: C.success, bg: C.successSoft};
    case 'IMPORTANT':
      return {accent: C.lilacText, bg: C.lilacSoft};
    case 'WARNING':
      return {accent: C.warning, bg: C.warningSoft};
    case 'CAUTION':
      return {accent: C.error, bg: C.errorSoft};
    case 'NOTE':
      return {accent: C.info, bg: C.infoSoft};
    default:
      return {accent: C.jade, bg: C.bgMain};
  }
}

const styles = StyleSheet.create({
  container: {gap: 8},
  containerCompact: {gap: 5},
  h1: {fontSize: 18, fontWeight: '800', color: C.textPrimary, lineHeight: 24, marginTop: 4},
  h2: {fontSize: 16.5, fontWeight: '800', color: C.textPrimary, lineHeight: 22, marginTop: 4},
  h3: {fontSize: 15, fontWeight: '700', color: C.textPrimary, lineHeight: 21, marginTop: 2},
  h4: {fontSize: 14, fontWeight: '700', color: C.textPrimary, lineHeight: 20},
  headingCompact: {fontSize: 14, lineHeight: 19},
  paragraph: {fontSize: 14.5, color: C.textPrimary, lineHeight: 21.5},
  paragraphCompact: {fontSize: 13, lineHeight: 19},
  bold: {fontWeight: '700', color: C.textPrimary},
  italic: {fontStyle: 'italic'},
  strike: {textDecorationLine: 'line-through', color: C.textSecondary},
  inlineCode: {
    fontFamily: 'monospace',
    fontSize: 12.5,
    backgroundColor: C.surfaceSecondary,
    color: C.jadeHover,
  },
  link: {color: C.jade, textDecorationLine: 'underline', fontWeight: '600'},
  fileChip: {
    fontFamily: 'monospace',
    fontSize: 12.5,
    color: C.info,
    backgroundColor: C.infoSoft,
    fontWeight: '600',
  },
  codeCard: {
    backgroundColor: C.terminalBg,
    borderRadius: R.md,
    borderWidth: 1,
    borderColor: C.terminalBorder,
    overflow: 'hidden',
  },
  codeHeader: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    paddingHorizontal: 11,
    paddingVertical: 6,
    backgroundColor: C.terminalSurface,
    borderBottomWidth: 1,
    borderBottomColor: C.terminalBorder,
  },
  codeLang: {
    fontSize: 11.5,
    fontWeight: '700',
    color: C.terminalTextSecondary,
    textTransform: 'lowercase',
    fontFamily: 'monospace',
  },
  copyBtn: {
    paddingHorizontal: 9,
    paddingVertical: 3,
    borderRadius: R.sm,
    backgroundColor: 'rgba(255,255,255,0.08)',
  },
  copyBtnText: {fontSize: 11.5, fontWeight: '700', color: C.terminalJade},
  codeScrollContent: {padding: 11},
  codeText: {
    fontFamily: 'monospace',
    fontSize: 12.5,
    lineHeight: 18.5,
    color: C.terminalTextPrimary,
  },
  list: {gap: 5},
  listRow: {flexDirection: 'row', alignItems: 'flex-start', gap: 7},
  listMarker: {fontSize: 14, fontWeight: '700', color: C.jade, minWidth: 16, lineHeight: 21},
  listText: {flex: 1, fontSize: 14.5, color: C.textPrimary, lineHeight: 21},
  quoteBox: {
    borderLeftWidth: 3.5,
    borderRadius: R.sm,
    paddingHorizontal: 11,
    paddingVertical: 8,
    gap: 3,
  },
  alertLabel: {fontSize: 11, fontWeight: '800', letterSpacing: 0.6},
  quoteText: {fontSize: 13.5, color: C.textPrimary, lineHeight: 20},
  tableScroll: {borderRadius: R.md, borderWidth: 1, borderColor: C.border},
  table: {backgroundColor: C.surfacePrimary},
  tableRow: {flexDirection: 'row', borderBottomWidth: 1, borderBottomColor: C.border},
  tableHeaderRow: {backgroundColor: C.surfaceSecondary},
  tableRowAlt: {backgroundColor: C.bgMain},
  tableCell: {minWidth: 110, maxWidth: 240, paddingHorizontal: 10, paddingVertical: 7},
  tableHeaderText: {fontSize: 12.5, fontWeight: '700', color: C.textPrimary},
  tableCellText: {fontSize: 12.5, color: C.textPrimary, lineHeight: 18},
  hr: {height: 1, backgroundColor: C.border, marginVertical: 4},
});

