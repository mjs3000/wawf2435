<script setup lang="ts">
import type { FileNode } from '../../shared/tree'
defineProps<{ nodes: FileNode[], page: string }>()
</script>

<template>
  <ul class="branch">
    <li v-for="node in nodes" :key="node.name">
      <details v-if="node.children" open>
        <summary><span class="folder-icon" aria-hidden="true" />{{ node.name }}/</summary>
        <FileBranch :nodes="node.children" :page="page" />
      </details>
      <NuxtLink v-else :to="page + '#' + node.anchor" no-prefetch :title="'Show ' + node.name + ' in the writeup'">
        <span class="file-icon" aria-hidden="true" />{{ node.name }}
      </NuxtLink>
    </li>
  </ul>
</template>
