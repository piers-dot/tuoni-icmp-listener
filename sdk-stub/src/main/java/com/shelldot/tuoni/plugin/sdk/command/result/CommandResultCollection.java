package com.shelldot.tuoni.plugin.sdk.command.result;

import java.util.List;
import java.util.Map;
import java.util.Optional;

public interface CommandResultCollection {
    Map<String, CommandResult> getAllResults();
    <T extends CommandResult> List<T> getResultsOfType(Class<T> type);
    <T extends CommandResult> Optional<T> findEntryByNameAndType(String name, Class<T> type);
    Optional<CommandResult> findEntryByName(String name);
}
