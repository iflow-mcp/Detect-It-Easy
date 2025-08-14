#!/usr/bin/env node

const { Server } = require('@modelcontextprotocol/sdk/server/index.js');
const { StdioServerTransport } = require('@modelcontextprotocol/sdk/server/stdio.js');
const { CallToolRequestSchema, ListToolsRequestSchema } = require('@modelcontextprotocol/sdk/types.js');
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

class DetectItEasyServer {
  constructor() {
    this.server = new Server(
      {
        name: 'detect-it-easy-mcp',
        version: '1.0.0',
      },
      {
        capabilities: {
          tools: {},
        },
      }
    );

    this.setupToolHandlers();
    
    // Error handling
    this.server.onerror = (error) => console.error('[MCP Error]', error);
    process.on('SIGINT', async () => {
      await this.server.close();
      process.exit(0);
    });
  }

  setupToolHandlers() {
    this.server.setRequestHandler(ListToolsRequestSchema, async () => ({
      tools: [
        {
          name: 'analyze_file',
          description: 'Analyze a file using Detect It Easy to identify file type, packers, and other characteristics',
          inputSchema: {
            type: 'object',
            properties: {
              file_path: {
                type: 'string',
                description: 'Path to the file to analyze',
              },
              output_format: {
                type: 'string',
                enum: ['text', 'json'],
                description: 'Output format (text or json)',
                default: 'text'
              }
            },
            required: ['file_path'],
          },
        },
        {
          name: 'batch_analyze',
          description: 'Analyze multiple files in a directory using Detect It Easy',
          inputSchema: {
            type: 'object',
            properties: {
              directory_path: {
                type: 'string',
                description: 'Path to the directory containing files to analyze',
              },
              recursive: {
                type: 'boolean',
                description: 'Whether to analyze files recursively in subdirectories',
                default: false
              },
              file_extensions: {
                type: 'array',
                items: { type: 'string' },
                description: 'File extensions to analyze (e.g., [".exe", ".dll"])',
                default: []
              }
            },
            required: ['directory_path'],
          },
        },
        {
          name: 'get_signatures',
          description: 'Get information about available signatures and detection rules',
          inputSchema: {
            type: 'object',
            properties: {
              signature_type: {
                type: 'string',
                enum: ['all', 'pe', 'elf', 'mach', 'archive'],
                description: 'Type of signatures to list',
                default: 'all'
              }
            },
          },
        }
      ],
    }));

    this.server.setRequestHandler(CallToolRequestSchema, async (request) => {
      const { name, arguments: args } = request.params;

      try {
        switch (name) {
          case 'analyze_file':
            return await this.analyzeFile(args.file_path, args.output_format || 'text');
          
          case 'batch_analyze':
            return await this.batchAnalyze(
              args.directory_path, 
              args.recursive || false, 
              args.file_extensions || []
            );
          
          case 'get_signatures':
            return await this.getSignatures(args.signature_type || 'all');
          
          default:
            throw new Error(`Unknown tool: ${name}`);
        }
      } catch (error) {
        return {
          content: [
            {
              type: 'text',
              text: `Error: ${error.message}`,
            },
          ],
        };
      }
    });
  }

  async analyzeFile(filePath, outputFormat) {
    if (!fs.existsSync(filePath)) {
      throw new Error(`File not found: ${filePath}`);
    }

    return new Promise((resolve, reject) => {
      const args = [filePath];
      if (outputFormat === 'json') {
        args.push('-j');
      }

      const diec = spawn('diec', args);
      let stdout = '';
      let stderr = '';

      diec.stdout.on('data', (data) => {
        stdout += data.toString();
      });

      diec.stderr.on('data', (data) => {
        stderr += data.toString();
      });

      diec.on('close', (code) => {
        if (code !== 0) {
          reject(new Error(`diec exited with code ${code}: ${stderr}`));
          return;
        }

        resolve({
          content: [
            {
              type: 'text',
              text: `Analysis of ${filePath}:\n\n${stdout}`,
            },
          ],
        });
      });

      diec.on('error', (error) => {
        reject(new Error(`Failed to start diec: ${error.message}`));
      });
    });
  }

  async batchAnalyze(directoryPath, recursive, fileExtensions) {
    if (!fs.existsSync(directoryPath)) {
      throw new Error(`Directory not found: ${directoryPath}`);
    }

    const files = this.getFilesToAnalyze(directoryPath, recursive, fileExtensions);
    const results = [];

    for (const file of files) {
      try {
        const result = await this.analyzeFile(file, 'text');
        results.push(`File: ${file}\n${result.content[0].text}\n${'='.repeat(50)}`);
      } catch (error) {
        results.push(`File: ${file}\nError: ${error.message}\n${'='.repeat(50)}`);
      }
    }

    return {
      content: [
        {
          type: 'text',
          text: `Batch analysis of ${directoryPath}:\n\n${results.join('\n\n')}`,
        },
      ],
    };
  }

  getFilesToAnalyze(directoryPath, recursive, fileExtensions) {
    const files = [];
    const items = fs.readdirSync(directoryPath);

    for (const item of items) {
      const fullPath = path.join(directoryPath, item);
      const stat = fs.statSync(fullPath);

      if (stat.isDirectory() && recursive) {
        files.push(...this.getFilesToAnalyze(fullPath, recursive, fileExtensions));
      } else if (stat.isFile()) {
        if (fileExtensions.length === 0 || fileExtensions.some(ext => item.toLowerCase().endsWith(ext.toLowerCase()))) {
          files.push(fullPath);
        }
      }
    }

    return files;
  }

  async getSignatures(signatureType) {
    const dbPath = path.join(__dirname, 'db');
    
    if (!fs.existsSync(dbPath)) {
      throw new Error('Signature database not found');
    }

    const signatures = [];
    const dbFiles = fs.readdirSync(dbPath);

    for (const file of dbFiles) {
      if (file.endsWith('.sg')) {
        const filePath = path.join(dbPath, file);
        const content = fs.readFileSync(filePath, 'utf8');
        signatures.push(`${file}: ${content.split('\n').length} signatures`);
      }
    }

    return {
      content: [
        {
          type: 'text',
          text: `Available signatures (${signatureType}):\n\n${signatures.join('\n')}`,
        },
      ],
    };
  }

  async run() {
    const transport = new StdioServerTransport();
    await this.server.connect(transport);
    console.error('Detect It Easy MCP server running on stdio');
  }
}

const server = new DetectItEasyServer();
server.run().catch(console.error);