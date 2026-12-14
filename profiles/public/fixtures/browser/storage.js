"use strict";

const fixtureStorage = {
  read(task, initial) {
    const saved = localStorage.getItem("standpoint.fixture." + task);
    return saved === null ? initial : JSON.parse(saved);
  },

  write(task, state) {
    localStorage.setItem("standpoint.fixture." + task, JSON.stringify(state));
  }
};
